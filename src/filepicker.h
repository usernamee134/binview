#pragma once

#include <QObject>
#include <QString>

class FilePicker : public QObject {
    Q_OBJECT

public:
    explicit FilePicker(QObject *parent = nullptr) : QObject(parent) {}
    virtual void openFile(const QString &title) = 0;

signals:
    void fileSelected(const QString &path);
    void canceled();
    void failed(const QString &message);
};
