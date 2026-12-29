QT += core gui network qml quick quickcontrols2 dbus

CONFIG += c++17 release
TARGET = binview
TEMPLATE = app

QMAKE_CXXFLAGS += -fstack-protector-strong -D_FORTIFY_SOURCE=3
# Control-flow protection is spelled per architecture, and GCC rejects the
# option of the other one.
contains(QT_ARCH, x86_64|i386): QMAKE_CXXFLAGS += -fcf-protection=full
contains(QT_ARCH, arm64): QMAKE_CXXFLAGS += -mbranch-protection=standard
QMAKE_LFLAGS += -Wl,-z,relro,-z,now

HEADERS += \
    src/binaryparser.h \
    src/backend.h \
    src/binarydiff.h \
    src/filepicker.h \
    src/disassembler.h \
    src/machinecode.h \
    src/offlinenetwork.h \
    src/ordinalnames.h \
    src/riskyimports.h \
    src/ropgadgets.h \
    src/portalfilepicker.h \
    src/terminaltext.h \
    src/theme.h \
    src/translator.h

SOURCES += \
    src/main.cpp \
    src/binaryparser.cpp \
    src/stringxrefs.cpp \
    src/coderefs.cpp \
    src/disassembler.cpp \
    src/binarydiff.cpp \
    src/ropgadgets.cpp \
    src/backend.cpp \
    src/portalfilepicker.cpp \
    src/theme.cpp \
    src/translator.cpp

# The size-limited demangler. binutils, which gcc needs anyway, provides it.
LIBS += -liberty

LIBS += -lcapstone

RESOURCES += src/resources.qrc
