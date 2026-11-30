#ifndef KEY_DERIVATION_H
#define KEY_DERIVATION_H

#include <QByteArray>
#include <QMessageAuthenticationCode>
#include <QCryptographicHash>

/*
 * 轻量 KDF：预共享主密钥PSK派生的两把子密钥：【加密用 encKey(32B)】、【认证用 macKey(32B)】。
 */
class KeyDerivation
{
public:
    static QByteArray derive(const QByteArray &masterPsk, const QByteArray &context, int outLen)
    {
        // extract: PRK = HMAC-SHA256(key=context, data=masterPsk)
        QByteArray prk = QMessageAuthenticationCode::hash(masterPsk, context, QCryptographicHash::Sha256);
        // expand: 迭代 T(i+1)=HMAC(PRK, T(i)||i) 拼接后截断
        QByteArray okm, t;
        quint8 counter = 1;
        while (okm.size() < outLen) {
            QByteArray input = t;
            input.append(static_cast<char>(counter));
            t = QMessageAuthenticationCode::hash(input, prk, QCryptographicHash::Sha256);
            okm.append(t);
            ++counter;
        }
        return okm.left(outLen);
    }
    // 只用于 AES
    static QByteArray encKey(const QByteArray &masterPsk) {
        return derive(masterPsk, QByteArray("enc-v1"), 32);//32B 子密钥
    }
    // 只用于 HMAC
    static QByteArray macKey(const QByteArray &masterPsk) {
        return derive(masterPsk, QByteArray("mac-v1"), 32);//32B 子密钥
    }
};

#endif // KEY_DERIVATION_H
