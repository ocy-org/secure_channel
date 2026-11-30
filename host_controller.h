#ifndef HOST_CONTROLLER_H
#define HOST_CONTROLLER_H

#include <QObject>
#include <QTcpSocket>
#include <QSocketNotifier>
#include "secure_channel.h"

/*
 * HostController：私有协议客户端。
 *   连接 -> HELLO -> 收 CHALLENGE -> 回 AUTH(HMAC) -> 认证 -> 持续接收 DATA，
 *   并支持从标准输入下发控制指令(ping / set 阈值)。
 */
class HostController : public QObject
{
    Q_OBJECT
public:
    HostController(const QString &host, quint16 port, const QByteArray &masterPsk,
                   QObject *parent = nullptr);
    void start();

private slots:
    void onConnected();
    void onReadyRead();
    void onDisconnected();
    void onStdinReady();

private:
    void pumpBuffer();
    void handle(quint8 type, const QByteArray &payload);
    void sendCtrl(const QByteArray &json);

    QTcpSocket   m_sock;
    SecureChannel m_channel;
    QString       m_host;
    QByteArray    m_buffer;
    bool          m_authenticated = false;
    QSocketNotifier *m_stdinNotifier = nullptr;
};

#endif // HOST_CONTROLLER_H
