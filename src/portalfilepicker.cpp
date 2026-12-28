// Portal file chooser follows Omacut (MIT, David Heinemeier Hansson).
#include "portalfilepicker.h"

#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusReply>
#include <QUrl>
#include <QUuid>

PortalFilePicker::PortalFilePicker(QObject *parent) : FilePicker(parent) {}

void PortalFilePicker::openFile(const QString &title) {
    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.isConnected()) {
        emit failed(tr("Session D-Bus is not available for opening files."));
        return;
    }

    const QString token = "binview_" + QUuid::createUuid().toString(QUuid::Id128);
    QVariantMap options;
    options.insert("handle_token", token);
    options.insert("modal", true);

    QDBusInterface portal("org.freedesktop.portal.Desktop",
                          "/org/freedesktop/portal/desktop",
                          "org.freedesktop.portal.FileChooser",
                          bus);
    if (!portal.isValid()) {
        emit failed(tr("xdg-desktop-portal FileChooser is unavailable."));
        return;
    }

    if (!m_activeRequestPath.isEmpty()) {
        bus.disconnect("org.freedesktop.portal.Desktop", m_activeRequestPath,
                       "org.freedesktop.portal.Request", "Response",
                       this, SLOT(onPortalResponse(uint,QVariantMap)));
        m_activeRequestPath.clear();
    }

    QString sender = bus.baseService();
    if (sender.startsWith(':'))
        sender.remove(0, 1);
    sender.replace('.', '_');
    if (!sender.isEmpty()) {
        m_activeRequestPath = QStringLiteral("/org/freedesktop/portal/desktop/request/%1/%2").arg(sender, token);
        bus.connect("org.freedesktop.portal.Desktop", m_activeRequestPath,
                    "org.freedesktop.portal.Request", "Response",
                    this, SLOT(onPortalResponse(uint,QVariantMap)));
    }

    const QDBusReply<QDBusObjectPath> reply = portal.call("OpenFile", QString(), title, options);
    if (!reply.isValid()) {
        if (!m_activeRequestPath.isEmpty()) {
            bus.disconnect("org.freedesktop.portal.Desktop", m_activeRequestPath,
                           "org.freedesktop.portal.Request", "Response",
                           this, SLOT(onPortalResponse(uint,QVariantMap)));
            m_activeRequestPath.clear();
        }
        emit failed(tr("Could not open file chooser: %1").arg(reply.error().message()));
        return;
    }

    const QString actualPath = reply.value().path();
    if (actualPath != m_activeRequestPath) {
        if (!m_activeRequestPath.isEmpty()) {
            bus.disconnect("org.freedesktop.portal.Desktop", m_activeRequestPath,
                           "org.freedesktop.portal.Request", "Response",
                           this, SLOT(onPortalResponse(uint,QVariantMap)));
        }
        m_activeRequestPath = actualPath;
        bus.connect("org.freedesktop.portal.Desktop", m_activeRequestPath,
                    "org.freedesktop.portal.Request", "Response",
                    this, SLOT(onPortalResponse(uint,QVariantMap)));
    }
}

void PortalFilePicker::onPortalResponse(uint response, const QVariantMap &results) {
    QDBusConnection::sessionBus().disconnect(
        "org.freedesktop.portal.Desktop", m_activeRequestPath,
        "org.freedesktop.portal.Request", "Response",
        this, SLOT(onPortalResponse(uint,QVariantMap)));
    m_activeRequestPath.clear();

    if (response != 0) {
        emit canceled();
        return;
    }
    const QStringList uris = results.value("uris").toStringList();
    if (uris.isEmpty()) {
        emit canceled();
        return;
    }
    const QUrl url(uris.first());
    const QString local = url.isLocalFile() ? url.toLocalFile() : uris.first();
    if (!local.isEmpty())
        emit fileSelected(local);
}
