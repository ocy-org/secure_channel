#include <QCoreApplication>
#include <QStringList>
#include <QDebug>
#include "acquisition_device.h"
#include "host_controller.h"

/*
 * 同一份二进制通过命令行参数切换角色，便于本地一键联调：
 *   采集端(下位机):  ./qt_secure_channel --server
 *   上位机(客户端):  ./qt_secure_channel --client [host]
 *
 * 注意：master PSK 演示用常量；真实项目应出厂烧录 / 安全模块存储 / 配置注入，
 *       两端必须使用完全相同的主密钥，否则 encKey/macKey 派生结果不同，握手即失败。
 */
static const QByteArray kMasterPsk = QByteArrayLiteral("PSK-Factory-Default-Key-CHANGE-ME-2024");

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    QStringList args = app.arguments();

    if (args.size() >= 2 && args[1] == "--server") {
        DeviceServer server(9000, kMasterPsk);
        if (!server.listen()) return -1;
        return app.exec();
    }

    if (args.size() >= 2 && args[1] == "--client") {
        QString host = (args.size() >= 3) ? args[2] : QStringLiteral("127.0.0.1");
        HostController host_(host, 9000, kMasterPsk);
        host_.start();
        return app.exec();
    }

    qInfo().noquote() << "用法:";
    qInfo().noquote() << "  采集端 : ./qt_secure_channel --server";
    qInfo().noquote() << "  上位机 : ./qt_secure_channel --client [127.0.0.1]";
    return 0;
}
