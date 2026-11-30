# Qt 私有协议加密通信：设备采集端 + 上位机端
**AES-256-CBC 加密 + HMAC-SHA256 认证（Encrypt-then-MAC）+ 防重放 + PSK 握手**。

## 目录结构
- protocol_def.h        协议帧结构 / 常量 / 帧类型枚举
- key_derivation.h      从 master PSK 派生 encKey / macKey（HKDF 简化）
- secure_channel.h/.cpp 加解密 + 认证 + 防重放编解码核心（packFrame / unpackFrame）
- acquisition_device.h/.cpp  **设备采集端**（QTcpServer，周期上报传感器数据）
- host_controller.h/.cpp     **上位机端**（QTcpSocket，接收数据 + 下发控制指令）
- main.cpp              同一二进制按参数切换 server / client
- qt_secure_channel.pro Qt 工程文件
- qaesencryption.h/.cpp 你提供的库源码（已并入，可直接编译）

## 私有协议帧（大端）
+--------+---------+------+-----------+--------+----------+---------------+--------------+
| Magic  | Version | Type | Timestamp |  Seq   | PayLen   |  EncPayload   | HMAC-SHA256  |
|  2 B   |  1 B    | 1 B  |   4 B     |  4 B   |  2 B     | IV(16)+密文   |    32 B      |
+--------+---------+------+-----------+--------+----------+---------------+--------------+

## 通讯交互图
上位机                          设备<br>
   │── T_HELLO ──────────────────▶│<br>
   │                               │ 生成 16B 随机 nonce（每次不同）<br>
   │◀────────── T_CHALLENGE ──────│<br>
   │ token = HMAC(macKey, nonce)   │<br>
   │─────────── T_AUTH ──────────▶│ 校验 token == HMAC(macKey, nonce)<br>
   │                               │ 通过 → 开始周期上报；失败 → 断开<br>
1. 上位机 TCP 连接成功 -> 发 `HELLO`<br>
2. 设备回 `CHALLENGE`（一次性随机数 nonce）<br>
3. 上位机用 macKey 算 `HMAC(nonce)` 放进 `AUTH` 帧发回（Encrypt-then-MAC 全程加密）<br>
4. 设备本地复算比对，通过 -> `ACK auth_ok`，启动每秒采集上报<br>
5. 设备每 1s 发 `DATA` 帧；上位机可发 `CTRL`，设备回 `ACK`<br>

## 安全要点（与上一轮讲解一一对应）
- **Encrypt-then-MAC**：先加密后签名，接收端**先验 HMAC 再解密**，防 padding-oracle 与篡改。
- **防重放**：`Timestamp ±60s` 窗口 + `Seq` 单调递增滑动去重；每帧 IV 与 Seq 变化使 HMAC 必变。
- **密钥分离**：master PSK 经 KDF 拆成 encKey / macKey，加密与认证互不削弱。
- **恒定时间比较**：HMAC 校验用 `constTimeEqual`，抗时序侧信道。
- **粘包处理**：`pumpBuffer` 按帧边界循环拆帧，非法魔数丢 1 字节重同步，认证失败的帧整帧丢弃。

## 效果图
<img width="1145" height="545" alt="image" src="https://github.com/user-attachments/assets/0a7d51da-ae72-46ce-bc77-4698cf73ecb2" />
<img width="500" height="386" alt="image" src="https://github.com/user-attachments/assets/3cc66ed3-6786-4d76-a6ed-788b204f21c3" />

