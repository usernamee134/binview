#pragma once

#include <QDBusObjectPath>
#include <QVariantMap>

#include "filepicker.h"

// File chooser over xdg-desktop-portal D-Bus (following Omacut's pattern).
class PortalFilePicker : public FilePicker {
    Q_OBJECT

public:
    explicit PortalFilePicker(QObject *parent = nullptr);
    void openFile(const QString &title) override;

private slots:
    void onPortalResponse(uint response, const QVariantMap &results);

private:
    QString m_activeRequestPath;
};
