#include "acquisition_device.h"
#include "protocol_def.h"
#include "key_derivation.h"

#include <QTcpSocket>
#include <QDateTime>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRandomGenerator>
#include <QDebug>

using namespace Proto;

// ---------------- DeviceSession ----------------
DeviceSession::DeviceSession(QTcpSocket *sock, const QByteArray &masterPsk, QObject *parent)
    : QObject(parent), m_sock(sock),
      m_channel(KeyDerivation::encKey(masterPsk), KeyDerivation::macKey(masterPsk))
{
    m_collectTimer.setInterval(1000);
    connect(m_sock, &QTcpSocket::readyRead,      this, &DeviceSession::onReadyRead);
    connect(m_sock, &QTcpSocket::disconnected,   this, &DeviceSession::onDisconnected);
    connect(&m_collectTimer, &QTimer::timeout,   this, &DeviceSession::collectTick);

    qDebug().noquote() << "[设备] 上位机已接入:" << m_sock->peerAddress().toString()
                       << ":" << m_sock->peerPort();
}

void DeviceSession::sendFrame(quint8 type, const QByteArray &plain)
{
    qDebug().noquote() << "[设备] 发送帧 | type=0x"
                       << QByteArray::number(type, 16).rightJustified(2, '0')
                       << "| len=" << plain.size()
                       << "| body:" << plain;
    m_sock->write(m_channel.packFrame(type, plain));
}

void DeviceSession::onReadyRead()
{
    const QByteArray chunk = m_sock->readAll();
    qDebug().noquote() << "[设备] socket 收到" << chunk.size() << "字节，当前接收缓冲共"
                       << (m_buffer.size() + chunk.size()) << "字节";
    m_buffer.append(chunk);
    pumpBuffer();
}

void DeviceSession::pumpBuffer()
{
    while (true) {
        quint8 type; QByteArray payload; int consumed = 0;
        SecureChannel::UnpackError err;
        if (m_channel.unpackFrame(m_buffer, type, payload, consumed, err)) {
            m_buffer.remove(0, consumed);
            qDebug().noquote() << "[设备] 解包成功 | type=0x"
                               << QByteArray::number(type, 16).rightJustified(2, '0')
                               << "| payload_len=" << payload.size()
                               << "| 剩余缓冲=" << m_buffer.size() << "字节";
            handle(type, payload);
        } else if (err == SecureChannel::E_NEED_MORE) {
            break;                              // 等待更多字节
        } else if (consumed > 0) {
            m_buffer.remove(0, consumed);       // 丢弃整帧(认证/防重放/解密失败)
            qWarning().noquote() << "[设备] 丢弃整帧，原因:" << SecureChannel::errText(err)
                                 << "| 已消费" << consumed << "字节，剩余缓冲="
                                 << m_buffer.size() << "字节";
        } else {
            m_buffer.remove(0, 1);              // 头部非法，丢1字节重同步
            qWarning().noquote() << "[设备] 帧头非法，丢弃1字节重同步，剩余缓冲="
                                 << m_buffer.size() << "字节";
        }
    }
}

void DeviceSession::handle(quint8 type, const QByteArray &payload)
{
    QJsonParseError pe;
    QJsonObject obj = QJsonDocument::fromJson(payload, &pe).object();

    switch (type) {
    case T_HELLO: {
        qDebug().noquote() << "[设备] 收到 HELLO:" << QString::fromUtf8(payload);
        // 下发随机挑战码(防重放，每次不同)
        m_challengeNonce = QByteArray(16, '\0');
        QRandomGenerator::global()->fillRange(
            reinterpret_cast<quint32 *>(m_challengeNonce.data()), 16 / (int)sizeof(quint32));
        sendFrame(T_CHALLENGE, m_challengeNonce);
        qDebug().noquote() << "[设备] 已下发 CHALLENGE 挑战码";
        break;
    }
    case T_AUTH: {
        QByteArray expect = m_channel.computeHmac(m_challengeNonce);
        qDebug().noquote() << "[设备] 收到 AUTH 认证码:" << payload.toHex()
                           << "期望:" << expect.toHex();
        if (payload == expect) {
            m_authenticated = true;
            QJsonObject ack; ack["ack"] = "auth_ok";
            sendFrame(T_ACK, QJsonDocument(ack).toJson(QJsonDocument::Compact));
            m_collectTimer.start();
            qDebug().noquote() << "[设备] 身份认证通过，开始周期采集上报";
        } else {
            qWarning().noquote() << "[设备] AUTH 校验失败，认证码不匹配，断开连接";
            m_sock->disconnectFromHost();
        }
        break;
    }
    case T_CTRL: {
        if (!m_authenticated) {
            qWarning().noquote() << "[设备] 未认证，忽略 CTRL 指令";
            break;
        }
        if (pe.error != QJsonParseError::NoError) {
            qWarning().noquote() << "[设备] CTRL JSON 解析失败:" << pe.errorString()
                                 << "原始内容:" << QString::fromUtf8(payload);
            break;
        }
        QString cmd = obj.value("cmd").toString();
        QJsonObject ack; ack["ref"] = (int)QDateTime::currentMSecsSinceEpoch();
        qDebug().noquote() << "[设备] 收到 CTRL 指令:" << obj;
        if (cmd == "ping") {
            ack["result"] = "pong";
            qDebug().noquote() << "[设备] 执行 ping，回应 pong";
        } else if (cmd == "set_threshold") {
            m_threshold = obj.value("value").toDouble();
            ack["result"] = "threshold_set";
            ack["value"] = m_threshold;
            qDebug().noquote() << "[设备] 阈值已更新为" << m_threshold;
        } else {
            ack["result"] = "unknown_cmd";
            qWarning().noquote() << "[设备] 未知 CTRL 指令:" << cmd;
        }
        sendFrame(T_ACK, QJsonDocument(ack).toJson(QJsonDocument::Compact));
        break;
    }
    case T_HEARTBEAT:
        qDebug().noquote() << "[设备] 收到 HEARTBEAT 心跳，回应 hb_ack";
        sendFrame(T_ACK, QByteArray("{\"ack\":\"hb\"}"));
        break;
    case T_ACK:
        qDebug().noquote() << "[设备] 收到 ACK:" << QString::fromUtf8(payload);
        break;
    case T_DATA:
        qDebug().noquote() << "[设备] 收到 DATA:" << QString::fromUtf8(payload);
        break;
    default:
        qWarning().noquote() << "[设备] 收到未知类型帧: 0x"
                             << QByteArray::number(type, 16).rightJustified(2, '0')
                             << "原始内容:" << payload.toHex();
        break;
    }
}

void DeviceSession::collectTick()
{
    // 模拟一次传感器采集，业务数据用 JSON 承载
    QJsonObject d;
    d["seq"]   = m_counter;
    d["ts"]    = (qint64)QDateTime::currentSecsSinceEpoch();
    d["temp"]  = QRandomGenerator::global()->bounded(200, 301) / 10.0;  // 20.0~30.0
    d["press"] = QRandomGenerator::global()->bounded(9900, 10301) / 10.0;
    d["cnt"]   = m_counter;
    d["th"]    = m_threshold;
    m_counter++;
    QByteArray data = QJsonDocument(d).toJson(QJsonDocument::Compact);
    qDebug().noquote() << QString("[设备] 采集上报 -> 温度=%1℃ 压力=%2 计数=%3 阈值=%4")
                              .arg(d.value("temp").toDouble())
                              .arg(d.value("press").toDouble())
                              .arg(d.value("cnt").toInt())
                              .arg(d.value("th").toDouble());
    sendFrame(T_DATA, data);
}

void DeviceSession::onDisconnected()
{
    m_collectTimer.stop();
    qDebug().noquote() << "[设备] 上位机断开:" << m_sock->peerAddress().toString()
                       << "原因:" << m_sock->errorString();
    deleteLater();
}

// ---------------- DeviceServer ----------------
DeviceServer::DeviceServer(quint16 port, const QByteArray &masterPsk, QObject *parent)
    : QObject(parent), m_masterPsk(masterPsk)
{
    m_server.setMaxPendingConnections(16);
    connect(&m_server, &QTcpServer::newConnection, this, &DeviceServer::onNewConnection);
    m_server.listen(QHostAddress::Any, port);
}

bool DeviceServer::listen()
{
    if (!m_server.isListening()) {
        qCritical().noquote() << "[设备] 监听失败:" << m_server.errorString();
        return false;
    }
    qDebug().noquote() << "[设备] 采集端已监听端口" << m_server.serverPort()
                       << "(等待上位机连接，协议=私有 AES-256-CBC + HMAC-SHA256)";
    return true;
}

void DeviceServer::onNewConnection()
{
    while (QTcpSocket *s = m_server.nextPendingConnection()) {
        qDebug().noquote() << "[设备] 新连接来自:" << s->peerAddress().toString()
                           << ":" << s->peerPort();
        m_sessions << new DeviceSession(s, m_masterPsk, this);
    }
}
