QT += core gui network qml quick quickcontrols2 testlib dbus
CONFIG += c++17 testcase
TARGET = binview_tests
TEMPLATE = app

INCLUDEPATH += ../src

HEADERS += ../src/binaryparser.h ../src/backend.h ../src/filepicker.h ../src/offlinenetwork.h ../src/ordinalnames.h ../src/terminaltext.h ../src/theme.h ../src/translator.h
SOURCES += binview_tests.cpp ../src/binaryparser.cpp ../src/stringxrefs.cpp ../src/coderefs.cpp ../src/disassembler.cpp ../src/binarydiff.cpp ../src/ropgadgets.cpp ../src/backend.cpp ../src/theme.cpp ../src/translator.cpp
LIBS += -liberty -lcapstone
