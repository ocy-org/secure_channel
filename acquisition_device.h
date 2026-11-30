#ifndef ACQUISITION_DEVICE_H
#define ACQUISITION_DEVICE_H

#include <QObject>
#include <QTcpServer>
#include <QTimer>
#include "secure_channel.h"

class QTcpSocket;

/*
 * DeviceSession：单条上位机连接的生命周期管理 + 私有协议收发。
 *   连接建立后做 PSK 单向身份认证(设备认证上位机)：
 *     HELLO -> CHALLENGE(随机数) -> AUTH(HMAC(随机数)) -> 认证通过 -> 周期上报采集数据。
 *   认证通过前收到的 DATA/CTRL 一律拒绝。
 */
class DeviceSession : public QObject
{
    Q_OBJECT
public:
    DeviceSession(QTcpSocket *sock, const QByteArray &masterPsk, QObject *parent = nullptr);

private slots:
    void onReadyRead();
    void onDisconnected();
    void collectTick();

private:
    void handle(quint8 type, const QByteArray &payload);
    void sendFrame(quint8 type, const QByteArray &plain);
    void pumpBuffer();

    QTcpSocket     *m_sock;
    SecureChannel   m_channel;
    QByteArray      m_buffer;
    bool            m_authenticated = false;
    QByteArray      m_challengeNonce;   // 下发给上位机的挑战码
    QTimer          m_collectTimer;
    int             m_counter = 0;      // 模拟传感器累计计数
    double          m_threshold = 50.0; // 上位机可下发的设定阈值
};

/*
 * DeviceServer：监听 TCP 端口，每来一个上位机连接即创建一个 DeviceSession。
 */
class DeviceServer : public QObject
{
    Q_OBJECT
public:
    DeviceServer(quint16 port, const QByteArray &masterPsk, QObject *parent = nullptr);
    bool listen();

private slots:
    void onNewConnection();

private:
    QTcpServer  m_server;
    QByteArray  m_masterPsk;
    QList<DeviceSession *> m_sessions;
};

#endif // ACQUISITION_DEVICE_H
