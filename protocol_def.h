#ifndef PROTOCOL_DEF_H
#define PROTOCOL_DEF_H

#include <QtGlobal>

/*
 * 私有协议帧结构（字段全部采用大端 / 网络字节序）：
 *  +--------+---------+------+-----------+--------+----------+---------------+--------------+
 *  | Magic  | Version | Type | Timestamp |  Seq   | PayLen   | EncPayload    | HMAC-SHA256  |
 *  |  2 B   |   1 B   | 1 B  |   4 B     |  4 B   |   2 B    |  PayLen B     |    32 B      |
 *  +--------+---------+------+-----------+--------+----------+---------------+--------------+
 *   0xABCD    0x01     枚举    unix秒      递增序列  IV(16)+密文  业务数据密文    覆盖Magic密文
 *
 *  私有协议安全设计：
 *   1) 先 AES 加密业务数据，再对「包头+密文」整体算 HMAC；接收端倒过来：先验 HMAC，通过后才解密。
 *   2) 防重放：Timestamp 落在 ±窗口内 + Seq 单调递增且不重复（滑动窗口去重）。
 *   3) 机密性：业务 Payload 加密；「包头+密文」整体算 HMAC防篡改。
 *   4) PSK：双方出厂预置同一主密钥，本地派生 encKey / macKey（见 key_derivation.h）。
 */

namespace Proto {

const quint16 MAGIC    = 0xABCD;   // 协议魔数，私有协议帧头
const quint8  VERSION  = 0x01;     // 协议版本

const int HEADER_LEN = 14;         // 2+1+1+4+4+2
const int HMAC_LEN   = 32;         // SHA-256
const int IV_LEN     = 16;         // AES-CBC IV，随 EncPayload 明文传输(IV 无需保密)

const int    TS_WINDOW_SEC = 60;   // 时间戳有效窗口 ±60s
const qint64 SEQ_WINDOW    = 1024; // 序列号滑动窗口

enum FrameType : quint8 {
    T_HELLO     = 0x01,  // 上位机 -> 设备：连接后打招呼
    T_CHALLENGE = 0x02,  // 设备 -> 上位机：下发随机挑战码
    T_AUTH      = 0x03,  // 上位机 -> 设备：对挑战码签名应答
    T_DATA      = 0x10,  // 设备 -> 上位机：采集数据上报
    T_CTRL      = 0x20,  // 上位机 -> 设备：控制指令
    T_ACK       = 0x21,  // 设备 -> 上位机：指令回执
    T_HEARTBEAT = 0x30,  // 双向：心跳
};

inline const char *typeName(quint8 t) {
    switch (t) {
    case T_HELLO:     return "HELLO";
    case T_CHALLENGE: return "CHALLENGE";
    case T_AUTH:      return "AUTH";
    case T_DATA:      return "DATA";
    case T_CTRL:      return "CTRL";
    case T_ACK:       return "ACK";
    case T_HEARTBEAT: return "HEARTBEAT";
    default:          return "UNKNOWN";
    }
}

} // namespace Proto

#endif // PROTOCOL_DEF_H
