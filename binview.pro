QT += core gui network qml quick quickcontrols2 dbus

CONFIG += c++17 release
TARGET = binview
TEMPLATE = app

QMAKE_CXXFLAGS += -fstack-protector-strong -fcf-protection=full -D_FORTIFY_SOURCE=3
QMAKE_LFLAGS += -Wl,-z,relro,-z,now

HEADERS += \
    src/binaryparser.h \
    src/backend.h \
    src/filepicker.h \
    src/offlinenetwork.h \
    src/portalfilepicker.h \
    src/terminaltext.h \
    src/theme.h \
    src/translator.h

SOURCES += \
    src/main.cpp \
    src/binaryparser.cpp \
    src/backend.cpp \
    src/portalfilepicker.cpp \
    src/theme.cpp \
    src/translator.cpp

# The size-limited demangler. binutils, which gcc needs anyway, provides it.
LIBS += -liberty

RESOURCES += src/resources.qrc
