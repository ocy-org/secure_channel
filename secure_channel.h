#ifndef SECURE_CHANNEL_H
#define SECURE_CHANNEL_H

#include <QByteArray>
#include <QSet>
#include <QtGlobal>

/*
 * SecureChannel：私有协议的加解密 + 认证 + 防重放编解码器。
 * 一台设备 / 一条上位机连接各持有一个实例（独立维护自己的发送序列号与对端序列号去重窗口）。
 * 内部复用用户提供的 QAESEncryption 做 AES-256-CBC，
 * 复用 Qt 自带 QMessageAuthenticationCode 做 HMAC-SHA256。
 */
class SecureChannel
{
public:
    // 解包错误码
    enum UnpackError {
        OK = 0,
        E_NEED_MORE,      // 缓冲不足，等待更多字节
        E_BAD_MAGIC,      // 魔数非法
        E_BAD_VERSION,    // 版本不匹配
        E_BAD_LENGTH,     // 帧长不自洽
        E_HMAC_FAIL,      // 认证码校验失败(篡改/伪造/密钥不符)
        E_REPLAY_TS,      // 时间戳超窗(过期或未来包)
        E_REPLAY_SEQ,     // 序列号重放
        E_CRYPTO          // AES 解密/去填充失败
    };

    explicit SecureChannel(const QByteArray &encKey, const QByteArray &macKey);

    // 打包一帧：输入明文业务数据 + 帧类型，返回完整可发送的字节流
    QByteArray packFrame(quint8 type, const QByteArray &plainPayload);

    // 从接收缓冲中尝试取出一帧：
    //   返回 true 表示成功解出一帧，type/plainPayload 被填充，consumed 为消费的字节数
    //   返回 false 时通过 err 给出原因；E_NEED_MORE 表示需等待更多数据
    bool unpackFrame(const QByteArray &buffer, quint8 &type, QByteArray &plainPayload,
                     int &consumed, UnpackError &err);

    // 计算 HMAC-SHA256(macKey, data)，握手 challenge-response 也要用到
    QByteArray computeHmac(const QByteArray &data) const;
    QByteArray macKey() const { return m_macKey; }

    static QString errText(UnpackError e);

private:
    QByteArray aesEncrypt(const QByteArray &plain, const QByteArray &iv) const;
    QByteArray aesDecrypt(const QByteArray &cipher, const QByteArray &iv) const;

    QByteArray m_encKey;   // 32B
    QByteArray m_macKey;   // 32B

    quint32  m_txSeq = 0;            // 本端发送序列号
    qint64   m_lastPeerSeq = -1;     // 已接受的对端最大序列号
    QSet<qint64> m_recentSeq;        // 乱序到达的最近序列号去重集合
};

#endif // SECURE_CHANNEL_H
