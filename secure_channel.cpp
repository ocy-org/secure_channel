#include "secure_channel.h"
#include "protocol_def.h"
#include "qaesencryption.h"

#include <QDateTime>
#include <QMessageAuthenticationCode>
#include <QCryptographicHash>
#include <QRandomGenerator>
#include <QtGlobal>
#include <cmath>

using namespace Proto;

static QByteArray be16(quint16 v) {
    QByteArray b(2, '\0');
    b[0] = char((v >> 8) & 0xFF);
    b[1] = char(v & 0xFF);
    return b;
}
static QByteArray be32(quint32 v) {
    QByteArray b(4, '\0');
    b[0] = char((v >> 24) & 0xFF);
    b[1] = char((v >> 16) & 0xFF);
    b[2] = char((v >> 8) & 0xFF);
    b[3] = char(v & 0xFF);
    return b;
}
static quint16 rd16(const QByteArray &b, int off) {
    return (quint16(quint8(b[off])) << 8) | quint8(b[off + 1]);
}
static quint32 rd32(const QByteArray &b, int off) {
    return (quint32(quint8(b[off])) << 24) | (quint32(quint8(b[off+1])) << 16) |
           (quint32(quint8(b[off+2])) << 8)  |  quint32(quint8(b[off+3]));
}
// 恒定时间比较，避免通过耗时侧信道探测 HMAC 前缀
static bool constTimeEqual(const QByteArray &a, const QByteArray &b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (int i = 0; i < a.size(); ++i)
        diff |= (unsigned char)a[i] ^ (unsigned char)b[i];
    return diff == 0;
}

SecureChannel::SecureChannel(const QByteArray &encKey, const QByteArray &macKey)
    : m_encKey(encKey), m_macKey(macKey) {}

QByteArray SecureChannel::aesEncrypt(const QByteArray &plain, const QByteArray &iv) const {
    QAESEncryption aes(QAESEncryption::AES_256, QAESEncryption::CBC, QAESEncryption::PKCS7);
    return aes.encode(plain, m_encKey, iv);
}
QByteArray SecureChannel::aesDecrypt(const QByteArray &cipher, const QByteArray &iv) const {
    QAESEncryption aes(QAESEncryption::AES_256, QAESEncryption::CBC, QAESEncryption::PKCS7);
    QByteArray dec = aes.decode(cipher, m_encKey, iv);
    return QAESEncryption::RemovePadding(dec, QAESEncryption::PKCS7);
}

QByteArray SecureChannel::computeHmac(const QByteArray &data) const {
    return QMessageAuthenticationCode::hash(data, m_macKey, QCryptographicHash::Sha256);
}

QByteArray SecureChannel::packFrame(quint8 type, const QByteArray &plainPayload)
{
    // 1) 随机 IV + AES-256-CBC 加密业务数据，EncPayload = IV || 密文
    QByteArray iv(IV_LEN, '\0');
    QRandomGenerator::global()->fillRange(
        reinterpret_cast<quint32 *>(iv.data()), IV_LEN / (int)sizeof(quint32));
    QByteArray cipher = aesEncrypt(plainPayload, iv);
    QByteArray encPayload = iv + cipher;

    // 2) 组装明文包头
    quint32 ts = (quint32)QDateTime::currentSecsSinceEpoch();
    QByteArray header;
    header += be16(MAGIC);
    header.append((char)VERSION);
    header.append((char)type);
    header += be32(ts);
    header += be32(m_txSeq);
    header += be16((quint16)encPayload.size());

    // 3) Encrypt-then-MAC：HMAC 覆盖 包头 + 密文
    QByteArray signedData = header + encPayload;
    QByteArray hmac = computeHmac(signedData);

    QByteArray frame = signedData + hmac;
    m_txSeq++;   // 单调递增，保证每帧 HMAC 不同(天然防重放)
    return frame;
}

bool SecureChannel::unpackFrame(const QByteArray &buffer, quint8 &type, QByteArray &plainPayload,
                                int &consumed, UnpackError &err)
{
    consumed = 0;
    if (buffer.size() < HEADER_LEN) { err = E_NEED_MORE; return false; }

    if (rd16(buffer, 0) != MAGIC)    { err = E_BAD_MAGIC;   return false; }
    if ((quint8)buffer[2] != VERSION){ err = E_BAD_VERSION; return false; }

    type    = (quint8)buffer[3];
    quint32 ts   = rd32(buffer, 4);
    quint32 seq  = rd32(buffer, 8);
    quint16 payLen = rd16(buffer, 12);

    int total = HEADER_LEN + (int)payLen + HMAC_LEN;
    if (buffer.size() < total) { err = E_NEED_MORE; return false; }

    QByteArray signedData = buffer.left(HEADER_LEN + (int)payLen);
    QByteArray recvHmac   = buffer.mid(HEADER_LEN + (int)payLen, HMAC_LEN);
    // 先验 HMAC，再解密 —— Encrypt-then-MAC 的核心顺序
    if (!constTimeEqual(recvHmac, computeHmac(signedData))) { err = E_HMAC_FAIL; consumed = total; return false; }

    // 防重放：时间戳窗口
    qint64 now = QDateTime::currentSecsSinceEpoch();
    if (std::llabs(now - (qint64)ts) > TS_WINDOW_SEC) { err = E_REPLAY_TS; consumed = total; return false; }

    // 防重放：序列号去重(滑动窗口)
    qint64 qs = (qint64)seq;
    if (m_lastPeerSeq >= 0 && qs < m_lastPeerSeq - SEQ_WINDOW) { err = E_REPLAY_SEQ; consumed = total; return false; }
    if (m_recentSeq.contains(qs)) { err = E_REPLAY_SEQ; consumed = total; return false; }
    m_recentSeq.insert(qs);
    if (qs > m_lastPeerSeq) m_lastPeerSeq = qs;
    if (m_recentSeq.size() > SEQ_WINDOW) {   // 清理窗口外的旧序列号
        QSet<qint64> keep;
        for (qint64 s : m_recentSeq)
            if (s >= m_lastPeerSeq - SEQ_WINDOW) keep.insert(s);
        m_recentSeq = keep;
    }

    // 通过认证与防重放后才解密
    QByteArray encPayload = buffer.mid(HEADER_LEN, (int)payLen);
    if (encPayload.size() < IV_LEN) { err = E_CRYPTO; consumed = total; return false; }
    QByteArray iv     = encPayload.left(IV_LEN);
    QByteArray cipher = encPayload.mid(IV_LEN);
    plainPayload = aesDecrypt(cipher, iv);

    consumed = total;
    err = OK;
    return true;
}

QString SecureChannel::errText(UnpackError e) {
    switch (e) {
    case OK:            return "OK";
    case E_NEED_MORE:   return "数据不足，等待更多字节";
    case E_BAD_MAGIC:   return "魔数非法";
    case E_BAD_VERSION: return "版本不匹配";
    case E_BAD_LENGTH:  return "帧长不自洽";
    case E_HMAC_FAIL:   return "HMAC 校验失败(疑似篡改或密钥不符)";
    case E_REPLAY_TS:   return "时间戳超窗(过期或未来包)";
    case E_REPLAY_SEQ:  return "序列号重放";
    case E_CRYPTO:      return "AES 解密或去填充失败";
    }
    return "未知错误";
}
