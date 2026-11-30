QT       += core gui network

greaterThan(QT_MAJOR_VERSION, 4): QT += widgets

CONFIG += c++11

# You can make your code fail to compile if it uses deprecated APIs.
# In order to do so, uncomment the following line.
#DEFINES += QT_DISABLE_DEPRECATED_BEFORE=0x060000    # disables all the APIs deprecated before Qt 6.0.0

SOURCES += \
    acquisition_device.cpp \
    host_controller.cpp \
    main.cpp \
    qaesencryption.cpp \
    secure_channel.cpp

HEADERS += \
    acquisition_device.h \
    host_controller.h \
    key_derivation.h \
    protocol_def.h \
    qaes_openssl.h \
    qaesencryption.h \
    secure_channel.h

#FORMS += \
#    mainwindow.ui

# Default rules for deployment.
qnx: target.path = /tmp/$${TARGET}/bin
else: unix:!android: target.path = /opt/$${TARGET}/bin
!isEmpty(target.path): INSTALLS += target

RESOURCES += \
    res.qrc
