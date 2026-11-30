#ifndef QAES_OPENSSL_H
#define QAES_OPENSSL_H
// qaes_openssl.h
#include <QByteArray>
#include <QCryptographicHash>
#include <QRandomGenerator>
#include "qaesencryption.h"

class QAesOpenssl {
public:
    static QByteArray encrypt(const QByteArray &data, const QString &password) {
        // 生成随机salt
        QByteArray salt = generateSalt(8);

        // 生成密钥和IV
        KeyIV keyiv = generateKeyIV(password.toUtf8(), salt);

        // 使用修正后的QAESEncryption接口
        QAESEncryption aes(QAESEncryption::AES_256, QAESEncryption::CBC, QAESEncryption::PKCS7);
        QByteArray encrypted = aes.encode(data, keyiv.key, keyiv.iv);

        // 组合Salted头
        return ("Salted__" + salt + encrypted).toBase64();
    }

    static QByteArray decrypt(const QByteArray &data, const QString &password) {
        QByteArray decoded = QByteArray::fromBase64(data);

        // 提取salt和密文
        if (!decoded.startsWith("Salted__") || decoded.size() < 16) {
            return QByteArray();
        }
        QByteArray salt = decoded.mid(8, 8);
        QByteArray cipherData = decoded.mid(16);

        // 生成密钥和IV
        KeyIV keyiv = generateKeyIV(password.toUtf8(), salt);

        QAESEncryption aes(QAESEncryption::AES_256, QAESEncryption::CBC, QAESEncryption::PKCS7);
        QByteArray decrypted = aes.decode(cipherData, keyiv.key, keyiv.iv);

        // 手动移除PKCS#7填充（核心修复）
        const int AES_BLOCK_SIZE = 16;
        if (!decrypted.isEmpty()) {
            char lastChar = decrypted.back();
            if (lastChar > 0 && lastChar <= AES_BLOCK_SIZE) {
                if (decrypted.right(lastChar).count(lastChar) == lastChar) {
                    decrypted.chop(lastChar);
                }
            }
        }

        return decrypted;
    }

private:
    struct KeyIV {
        QByteArray key;
        QByteArray iv;
    };

    static QByteArray generateSalt(int length) {
        QByteArray salt;
        salt.resize(length);
        QRandomGenerator::global()->fillRange(
            reinterpret_cast<quint32*>(salt.data()),
            length / sizeof(quint32)
        );
        return salt;
    }

    static KeyIV generateKeyIV(const QByteArray &password, const QByteArray &salt) {
        QByteArray keyivData;
        QByteArray md5Hash;
        QCryptographicHash md5(QCryptographicHash::Md5);

        const int keySize = 32; // AES-256
        const int ivSize = 16;  // IV for CBC
        const int required = keySize + ivSize;

        while (keyivData.size() < required) {
            md5.reset();
            if (!md5Hash.isEmpty()) {
                md5.addData(md5Hash);
            }
            md5.addData(password);
            md5.addData(salt);
            md5Hash = md5.result();
            keyivData.append(md5Hash);
        }

        return {
            keyivData.left(keySize),
            keyivData.mid(keySize, ivSize)
        };
    }
};
#endif // QAES_OPENSSL_H
