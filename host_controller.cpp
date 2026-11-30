#include "host_controller.h"
#include "protocol_def.h"
#include "key_derivation.h"
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QDebug>
#include <cstdio>
#include <unistd.h>

using namespace Proto;

HostController::HostController(const QString &host, quint16 port, const QByteArray &masterPsk,
                               QObject *parent)
    : QObject(parent),
      m_channel(KeyDerivation::encKey(masterPsk), KeyDerivation::macKey(masterPsk)),
      m_host(host)
{
    connect(&m_sock, &QTcpSocket::connected,    this, &HostController::onConnected);
    connect(&m_sock, &QTcpSocket::readyRead,    this, &HostController::onReadyRead);
    connect(&m_sock, &QTcpSocket::disconnected, this, &HostController::onDisconnected);

    // 监听标准输入，支持交互下发指令
    m_stdinNotifier = new QSocketNotifier(STDIN_FILENO, QSocketNotifier::Read, this);
    connect(m_stdinNotifier, &QSocketNotifier::activated, this, &HostController::onStdinReady);
}

void HostController::start()
{
    qDebug().noquote() << "[上位机] 正在连接" << m_host;
    m_sock.connectToHost(m_host, 9000);
}

void HostController::onConnected()
{
    qDebug().noquote() << "[上位机] TCP 已连接，发送 HELLO";
    m_sock.write(m_channel.packFrame(T_HELLO, QByteArray("{\"role\":\"host\"}")));
}

void HostController::onReadyRead()
{
    m_buffer.append(m_sock.readAll());
    pumpBuffer();
}

void HostController::pumpBuffer()
{
    while (true) {
        quint8 type; QByteArray payload; int consumed = 0;
        SecureChannel::UnpackError err;
        if (m_channel.unpackFrame(m_buffer, type, payload, consumed, err)) {
            m_buffer.remove(0, consumed);
            handle(type, payload);
        } else if (err == SecureChannel::E_NEED_MORE) {
            break;
        } else if (consumed > 0) {
            m_buffer.remove(0, consumed);
            qWarning().noquote() << "[上位机] 丢弃帧:" << SecureChannel::errText(err);
        } else {
            m_buffer.remove(0, 1);
        }
    }
}

void HostController::handle(quint8 type, const QByteArray &payload)
{
    switch (type) {
    case T_CHALLENGE: {
        // 用预共享 macKey 对挑战码签名回送，完成身份认证
        QByteArray token = m_channel.computeHmac(payload);
        m_sock.write(m_channel.packFrame(T_AUTH, token));
        qDebug().noquote() << "[上位机] 收到 CHALLENGE，已回 AUTH";
        break;
    }
    case T_ACK: {
        QJsonObject obj = QJsonDocument::fromJson(payload).object();
        if (obj.value("ack").toString() == "auth_ok") m_authenticated = true;
        qDebug().noquote() << "[上位机] ACK <-" << QString::fromUtf8(payload);
        break;
    }
    case T_DATA: {
        // 解密后的采集数据，业务侧在此入库/展示
        QJsonObject obj = QJsonDocument::fromJson(payload).object();
        qDebug().noquote() << QString("[上位机] 采集 <- 温度=%1℃ 压力=%2 计数=%3 阈值=%4")
                              .arg(obj.value("temp").toDouble())
                              .arg(obj.value("press").toDouble())
                              .arg(obj.value("cnt").toInt())
                              .arg(obj.value("th").toDouble());
        break;
    }
    default:
        break;
    }
}

void HostController::sendCtrl(const QByteArray &json)
{
    if (!m_authenticated) {
        qWarning().noquote() << "[上位机] 尚未认证完成，请稍候再下发指令";
        return;
    }
    m_sock.write(m_channel.packFrame(T_CTRL, json));
}

void HostController::onStdinReady()
{
    char line[256] = {0};
    if (fgets(line, sizeof(line), stdin)) {
        QString cmd = QString::fromUtf8(line).trimmed();
        if (cmd == "quit") { QCoreApplication::quit(); return; }
        if (cmd == "ping") {
            sendCtrl(QByteArray("{\"cmd\":\"ping\"}"));
            qDebug().noquote() << "[上位机] 已发送 ping";
        } else if (cmd.startsWith("set")) {
            QString v = cmd.mid(3).trimmed();
            QJsonObject o; o["cmd"] = "set_threshold"; o["value"] = v.toDouble();
            sendCtrl(QJsonDocument(o).toJson(QJsonDocument::Compact));
            qDebug().noquote() << "[上位机] 已下发 set_threshold=" << v;
        } else if (!cmd.isEmpty()) {
            qDebug().noquote() << "[上位机] 指令无效，可用: ping | set <阈值> | quit";
        }
    }
}

void HostController::onDisconnected()
{
    m_authenticated = false;
    qDebug().noquote() << "[上位机] 与设备断开";
}
