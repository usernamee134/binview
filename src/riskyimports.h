#pragma once

#include <QHash>
#include <QString>

// Why an imported function deserves a second look, or an empty string. This is
// a reading aid: calling strcpy is not a bug, but the bug is often next to it.
inline QString riskOfImport(const QString &name) {
    static const QHash<QString, QString> kRisks = [] {
        const QString bounds = QStringLiteral("no bounds check");
        const QString command = QStringLiteral("runs a command");
        const QString memory = QStringLiteral("changes memory permissions");
        const QString load = QStringLiteral("loads code");
        const QString inject = QStringLiteral("writes to another process");
        QHash<QString, QString> risks;
        for (const char *n : {"gets", "strcpy", "strcat", "stpcpy", "sprintf", "vsprintf", "wcscpy", "wcscat",
                              "scanf", "sscanf", "fscanf", "vscanf", "vsscanf", "vfscanf", "realpath", "getwd",
                              "lstrcpyA", "lstrcpyW", "lstrcatA", "lstrcatW"})
            risks.insert(QString::fromLatin1(n), bounds);
        for (const char *n : {"system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execvpe", "execve",
                              "posix_spawn", "posix_spawnp", "_wsystem", "_popen", "WinExec", "ShellExecuteA",
                              "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW", "CreateProcessA", "CreateProcessW"})
            risks.insert(QString::fromLatin1(n), command);
        for (const char *n : {"mprotect", "VirtualProtect", "VirtualProtectEx"})
            risks.insert(QString::fromLatin1(n), memory);
        for (const char *n : {"dlopen", "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"})
            risks.insert(QString::fromLatin1(n), load);
        for (const char *n : {"WriteProcessMemory", "CreateRemoteThread", "ptrace"})
            risks.insert(QString::fromLatin1(n), inject);
        risks.insert(QStringLiteral("gets"), QStringLiteral("cannot be used safely"));
        for (const char *n : {"mktemp", "tmpnam", "tempnam"})
            risks.insert(QString::fromLatin1(n), QStringLiteral("predictable file name"));
        return risks;
    }();
    // glibc exports the C99 scanf family under these names.
    if (name.startsWith(QLatin1String("__isoc99_")) || name.startsWith(QLatin1String("__isoc23_")))
        return kRisks.value(name.mid(9));
    return kRisks.value(name);
}
