#include "backend.h"

#include <QClipboard>
#include <QFileInfo>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QUrl>
#include <algorithm>

namespace {

constexpr int kBytesPerRow = 16;
constexpr int kMaxFilteredRows = 2500;

QString formatHex64(uint64_t v) {
    return QString("0x%1").arg(v, 0, 16);
}

QString formatFileSize(uint64_t bytes) {
    if (bytes < 1024)
        return QString("%1 B").arg(bytes);
    if (bytes < 1024ULL * 1024)
        return QString("%1 KiB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 1);
    if (bytes < 1024ULL * 1024 * 1024)
        return QString("%1 MiB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 2);
    return QString("%1 GiB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0), 0, 'f', 2);
}

} // namespace

void HexModel::setDataSource(const uint8_t *data, size_t size, const ParsedBinary *meta) {
    beginResetModel();
    m_data = data;
    m_size = size;
    m_meta = meta;
    m_highlightRow = -1;
    endResetModel();
    emit highlightChanged();
}

void HexModel::setHighlightOffset(uint64_t offset) {
    const int nextRow = (m_size > 0 && offset < m_size) ? static_cast<int>(offset / kBytesPerRow) : -1;
    if (nextRow == m_highlightRow)
        return;
    const int prevRow = m_highlightRow;
    m_highlightRow = nextRow;
    if (prevRow >= 0 && prevRow < rowCount())
        emit dataChanged(index(prevRow), index(prevRow), {HighlightedRole});
    if (nextRow >= 0 && nextRow < rowCount())
        emit dataChanged(index(nextRow), index(nextRow), {HighlightedRole});
    emit highlightChanged();
}

int HexModel::rowCount(const QModelIndex &parent) const {
    if (parent.isValid() || !m_data || m_size == 0)
        return 0;
    const uint64_t rows = (m_size + kBytesPerRow - 1) / kBytesPerRow;
    return static_cast<int>(std::min<uint64_t>(rows, 20000000ULL));
}

QVariant HexModel::data(const QModelIndex &index, int role) const {
    if (!index.isValid() || !m_data || index.row() < 0 || index.row() >= rowCount())
        return {};
    const uint64_t off = static_cast<uint64_t>(index.row()) * kBytesPerRow;
    const size_t count = static_cast<size_t>(std::min<uint64_t>(kBytesPerRow, m_size - off));

    switch (role) {
    case OffsetRole:
        return static_cast<qulonglong>(off);
    case OffsetHexRole:
        return QString("%1").arg(off, 8, 16, QChar('0'));
    case HexBytesRole: {
        QString out;
        out.reserve(50);
        for (int i = 0; i < kBytesPerRow; ++i) {
            if (i == 8)
                out.append(' ');
            if (static_cast<size_t>(i) < count) {
                out.append(QString("%1 ").arg(m_data[off + i], 2, 16, QChar('0')));
            } else {
                out.append("   ");
            }
        }
        return out.trimmed();
    }
    case AsciiRole: {
        QString out;
        out.reserve(kBytesPerRow);
        for (size_t i = 0; i < count; ++i) {
            const uint8_t b = m_data[off + i];
            out.append((b >= 0x20 && b <= 0x7e) ? QChar(b) : QChar('.'));
        }
        return out;
    }
    case SectionRole:
        return m_meta ? m_meta->sectionForOffset(off) : QString();
    case HighlightedRole:
        return index.row() == m_highlightRow;
    default:
        return {};
    }
}

QHash<int, QByteArray> HexModel::roleNames() const {
    return {
        {OffsetRole, "offset"},
        {OffsetHexRole, "offsetHex"},
        {HexBytesRole, "hexBytes"},
        {AsciiRole, "asciiText"},
        {SectionRole, "sectionName"},
        {HighlightedRole, "highlighted"}
    };
}

QString HexModel::formatSlice(uint64_t offset, size_t length, const QString &style) const {
    if (!m_data || offset >= m_size)
        return {};
    const size_t count = static_cast<size_t>(std::min<uint64_t>(length, m_size - offset));
    if (style == "c") {
        QStringList parts;
        for (size_t i = 0; i < count; ++i)
            parts << QString("0x%1").arg(m_data[offset + i], 2, 16, QChar('0'));
        return QString("const uint8_t bytes[%1] = { %2 };").arg(count).arg(parts.join(", "));
    }
    if (style == "python") {
        QString out = "b\"";
        for (size_t i = 0; i < count; ++i)
            out.append(QString("\\x%1").arg(m_data[offset + i], 2, 16, QChar('0')));
        out.append('"');
        return out;
    }
    QStringList hex;
    for (size_t i = 0; i < count; ++i)
        hex << QString("%1").arg(m_data[offset + i], 2, 16, QChar('0'));
    return hex.join(' ');
}

Backend::Backend(FilePicker *picker, QObject *parent)
    : QObject(parent), m_picker(picker) {
    if (m_picker) {
        connect(m_picker, &FilePicker::fileSelected, this, [this](const QString &path) {
            openFile(path);
        });
        connect(m_picker, &FilePicker::failed, this, [this](const QString &msg) {
            setError(msg);
        });
    }

    m_reloadDebounce.setSingleShot(true);
    m_reloadDebounce.setInterval(200);
    connect(&m_watcher, &QFileSystemWatcher::fileChanged, this, [this] { m_reloadDebounce.start(); });
    connect(&m_reloadDebounce, &QTimer::timeout, this, [this] {
        if (!m_parsed.filePath.isEmpty() && QFileInfo::exists(m_parsed.filePath))
            reload();
    });
}

Backend::~Backend() {
    unmapFile();
}

void Backend::unmapFile() {
    m_hexModel.setDataSource(nullptr, 0, nullptr);
    if (m_mapped && m_file.isOpen()) {
        m_file.unmap(m_mapped);
        m_mapped = nullptr;
    }
    m_mappedSize = 0;
    if (m_file.isOpen())
        m_file.close();
    m_fallbackBuffer.clear();
}

bool Backend::openFile(const QString &path) {
    const QString cleaned = path.trimmed();
    if (cleaned.isEmpty())
        return false;

    QFileInfo info(cleaned);
    if (!info.exists() || !info.isFile()) {
        setError(tr("File not found: %1").arg(cleaned));
        return false;
    }

    unmapFile();
    m_file.setFileName(info.absoluteFilePath());
    if (!m_file.open(QIODevice::ReadOnly)) {
        setError(tr("Could not open %1: %2").arg(info.fileName(), m_file.errorString()));
        return false;
    }

    const qint64 sz = m_file.size();
    if (sz <= 0) {
        unmapFile();
        setError(tr("File is empty: %1").arg(info.fileName()));
        return false;
    }

    const uint8_t *ptr = nullptr;
    m_mapped = m_file.map(0, sz);
    if (m_mapped) {
        ptr = reinterpret_cast<const uint8_t *>(m_mapped);
        m_mappedSize = static_cast<size_t>(sz);
    } else {
        // Fallback for special filesystems where mmap is unsupported.
        m_fallbackBuffer = m_file.readAll();
        ptr = reinterpret_cast<const uint8_t *>(m_fallbackBuffer.constData());
        m_mappedSize = static_cast<size_t>(m_fallbackBuffer.size());
    }

    m_parsed = BinaryParser::parseMemory(ptr, m_mappedSize, info.absoluteFilePath(), m_minStringLength);
    if (!m_parsed.valid) {
        setError(m_parsed.error);
    } else {
        setStatus(tr("Loaded %1 (%2, %3)").arg(m_parsed.fileName, m_parsed.format, formatFileSize(m_parsed.fileSize)));
    }

    m_hexModel.setDataSource(ptr, m_mappedSize, &m_parsed);
    rebuildFilteredSymbols();
    rebuildFilteredStrings();
    recordRecentFile(info.absoluteFilePath());

    if (!m_watcher.files().isEmpty())
        m_watcher.removePaths(m_watcher.files());
    m_watcher.addPath(info.absoluteFilePath());

    emit binaryChanged();
    return m_parsed.valid;
}

bool Backend::openUrl(const QString &urlOrPath) {
    const QUrl url(urlOrPath);
    if (url.isLocalFile())
        return openFile(url.toLocalFile());
    return openFile(urlOrPath);
}

void Backend::openFileDialog() {
    if (!m_picker) {
        setError(tr("File picker is not configured."));
        return;
    }
    m_picker->openFile(tr("Open Binary"));
}

bool Backend::reload() {
    if (m_parsed.filePath.isEmpty())
        return false;
    return openFile(m_parsed.filePath);
}

void Backend::setActiveTab(int tab) {
    const int clamped = std::clamp(tab, 0, 4);
    if (clamped != m_activeTab) {
        m_activeTab = clamped;
        emit activeTabChanged();
    }
}

void Backend::jumpToOffset(qulonglong offset) {
    if (m_mappedSize == 0)
        return;
    const uint64_t clamped = std::min<uint64_t>(offset, m_mappedSize - 1);
    m_hexModel.setHighlightOffset(clamped);
    m_hexJumpRow = static_cast<int>(clamped / kBytesPerRow);
    setActiveTab(4);
    emit hexJumpRequested(m_hexJumpRow);
}

bool Backend::jumpToAddress(const QString &expr) {
    if (m_mappedSize == 0)
        return false;
    QString s = expr.trimmed();
    if (s.isEmpty())
        return false;

    bool ok = false;
    uint64_t value = 0;
    if (s.startsWith("0x", Qt::CaseInsensitive))
        value = s.mid(2).toULongLong(&ok, 16);
    else
        value = s.toULongLong(&ok, 16);
    if (!ok)
        value = s.toULongLong(&ok, 10);
    if (!ok) {
        setError(tr("Invalid offset or virtual address: %1").arg(expr));
        return false;
    }

    uint64_t fileOff = 0;
    if (m_parsed.vaToOffset(value, &fileOff)) {
        jumpToOffset(fileOff);
        setStatus(tr("Jumped to VA %1 (offset %2)").arg(formatHex64(value), formatHex64(fileOff)));
        return true;
    }
    if (value < m_mappedSize) {
        jumpToOffset(value);
        setStatus(tr("Jumped to file offset %1").arg(formatHex64(value)));
        return true;
    }
    setError(tr("Address %1 is outside mapped sections and file size.").arg(formatHex64(value)));
    return false;
}

void Backend::copyText(const QString &text, const QString &label) {
    if (auto *cb = QGuiApplication::clipboard())
        cb->setText(text);
    setStatus(label.isEmpty() ? tr("Copied to clipboard.") : tr("Copied %1 to clipboard.").arg(label));
}

void Backend::copyHexRow(int row, const QString &style) {
    if (row < 0 || row >= m_hexModel.rowCount())
        return;
    const uint64_t off = static_cast<uint64_t>(row) * kBytesPerRow;
    const QString formatted = m_hexModel.formatSlice(off, kBytesPerRow, style);
    copyText(formatted, style.toUpper());
}

void Backend::copyJsonSummary() {
    const QByteArray json = QJsonDocument(toJsonObject()).toJson(QJsonDocument::Indented);
    copyText(QString::fromUtf8(json), "JSON");
}

void Backend::clearFeedback() {
    if (m_errorMessage.isEmpty() && m_statusMessage.isEmpty())
        return;
    m_errorMessage.clear();
    m_statusMessage.clear();
    emit feedbackChanged();
}

void Backend::setError(const QString &msg) {
    m_errorMessage = msg;
    m_statusMessage.clear();
    emit feedbackChanged();
}

void Backend::setStatus(const QString &msg) {
    m_statusMessage = msg;
    m_errorMessage.clear();
    emit feedbackChanged();
}

void Backend::recordRecentFile(const QString &path) {
    m_recentFiles.removeAll(path);
    m_recentFiles.prepend(path);
    while (m_recentFiles.size() > 8)
        m_recentFiles.removeLast();
    emit recentFilesChanged();
}

void Backend::setSymbolFilter(const QString &filter) {
    if (m_symbolFilter == filter)
        return;
    m_symbolFilter = filter;
    rebuildFilteredSymbols();
}

void Backend::setSymbolKindFilter(const QString &kind) {
    if (m_symbolKindFilter == kind)
        return;
    m_symbolKindFilter = kind;
    rebuildFilteredSymbols();
}

void Backend::rebuildFilteredSymbols() {
    m_filteredSymbols.clear();
    const QString needle = m_symbolFilter.trimmed();
    for (const auto &sym : m_parsed.symbols) {
        if (m_symbolKindFilter != "All" && sym.kind != m_symbolKindFilter)
            continue;
        if (!needle.isEmpty()
            && !sym.name.contains(needle, Qt::CaseInsensitive)
            && !sym.library.contains(needle, Qt::CaseInsensitive)
            && !sym.section.contains(needle, Qt::CaseInsensitive)) {
            continue;
        }
        QVariantMap map;
        map.insert("name", sym.name);
        map.insert("library", sym.library);
        map.insert("kind", sym.kind);
        map.insert("type", sym.type);
        map.insert("binding", sym.binding);
        map.insert("section", sym.section);
        map.insert("address", static_cast<qulonglong>(sym.address));
        map.insert("addressHex", sym.address != 0 ? formatHex64(sym.address) : QString("—"));
        map.insert("size", static_cast<qulonglong>(sym.size));
        m_filteredSymbols.append(map);
        if (m_filteredSymbols.size() >= kMaxFilteredRows)
            break;
    }
    emit symbolsFilterChanged();
}

void Backend::setStringFilter(const QString &filter) {
    if (m_stringFilter == filter)
        return;
    m_stringFilter = filter;
    rebuildFilteredStrings();
}

void Backend::setStringEncodingFilter(const QString &enc) {
    if (m_stringEncodingFilter == enc)
        return;
    m_stringEncodingFilter = enc;
    rebuildFilteredStrings();
}

void Backend::setMinStringLength(int len) {
    const int clamped = std::clamp(len, 3, 32);
    if (m_minStringLength == clamped)
        return;
    m_minStringLength = clamped;
    if (m_mappedSize > 0) {
        const uint8_t *ptr = m_mapped
                                 ? reinterpret_cast<const uint8_t *>(m_mapped)
                                 : reinterpret_cast<const uint8_t *>(m_fallbackBuffer.constData());
        m_parsed.strings = BinaryParser::extractStrings(ptr, m_mappedSize, m_parsed, m_minStringLength);
        emit binaryChanged();
    }
    rebuildFilteredStrings();
}

void Backend::rebuildFilteredStrings() {
    m_filteredStrings.clear();
    const QString needle = m_stringFilter.trimmed();
    for (const auto &s : m_parsed.strings) {
        if (m_stringEncodingFilter != "All" && s.encoding != m_stringEncodingFilter)
            continue;
        if (!needle.isEmpty()
            && !s.value.contains(needle, Qt::CaseInsensitive)
            && !s.section.contains(needle, Qt::CaseInsensitive)) {
            continue;
        }
        QVariantMap map;
        map.insert("fileOffset", static_cast<qulonglong>(s.fileOffset));
        map.insert("offsetHex", formatHex64(s.fileOffset));
        map.insert("vaHex", s.virtualAddress != 0 ? formatHex64(s.virtualAddress) : QString("—"));
        map.insert("section", s.section.isEmpty() ? QString("—") : s.section);
        map.insert("encoding", s.encoding);
        map.insert("value", s.value);
        m_filteredStrings.append(map);
        if (m_filteredStrings.size() >= kMaxFilteredRows)
            break;
    }
    emit stringsFilterChanged();
}

QVariantMap Backend::summary() const {
    QVariantMap m;
    m.insert("fileName", m_parsed.fileName);
    m.insert("filePath", m_parsed.filePath);
    m.insert("fileSize", static_cast<qulonglong>(m_parsed.fileSize));
    m.insert("fileSizeHuman", formatFileSize(m_parsed.fileSize));
    m.insert("sha256", m_parsed.sha256);
    m.insert("md5", m_parsed.md5);
    m.insert("format", m_parsed.format);
    m.insert("fileType", m_parsed.fileType);
    m.insert("architecture", m_parsed.architecture);
    m.insert("endianness", m_parsed.endianness);
    m.insert("entryPointHex", formatHex64(m_parsed.entryPoint));
    m.insert("imageBaseHex", formatHex64(m_parsed.imageBase));
    m.insert("interpreter", m_parsed.interpreter);
    m.insert("subsystem", m_parsed.subsystem);
    m.insert("stripped", m_parsed.stripped);
    m.insert("overallEntropy", m_parsed.overallEntropy);
    m.insert("neededLibraries", m_parsed.neededLibraries);
    m.insert("sectionCount", m_parsed.sections.size());
    m.insert("segmentCount", m_parsed.segments.size());
    m.insert("symbolCount", m_parsed.symbols.size());
    m.insert("stringCount", m_parsed.strings.size());
    return m;
}

QVariantList Backend::mitigations() const {
    QVariantList list;
    for (const auto &item : m_parsed.mitigations) {
        QVariantMap m;
        m.insert("name", item.name);
        m.insert("status", item.status);
        m.insert("level", item.level);
        m.insert("detail", item.detail);
        list.append(m);
    }
    return list;
}

QVariantList Backend::findings() const {
    QVariantList list;
    for (const auto &f : m_parsed.findings) {
        QVariantMap m;
        m.insert("severity", f.severity);
        m.insert("title", f.title);
        m.insert("detail", f.detail);
        list.append(m);
    }
    return list;
}

QVariantList Backend::sections() const {
    QVariantList list;
    for (const auto &sec : m_parsed.sections) {
        QVariantMap m;
        m.insert("name", sec.name);
        m.insert("type", sec.type);
        m.insert("vaHex", formatHex64(sec.virtualAddress));
        m.insert("offset", static_cast<qulonglong>(sec.fileOffset));
        m.insert("offsetHex", formatHex64(sec.fileOffset));
        m.insert("fileSize", static_cast<qulonglong>(sec.fileSize));
        m.insert("sizeHuman", formatFileSize(sec.fileSize));
        m.insert("virtualSize", static_cast<qulonglong>(sec.virtualSize));
        m.insert("permissions", sec.permissions());
        m.insert("writable", sec.writable);
        m.insert("executable", sec.executable);
        m.insert("entropy", sec.entropy);
        list.append(m);
    }
    return list;
}

QVariantList Backend::segments() const {
    QVariantList list;
    for (const auto &seg : m_parsed.segments) {
        QVariantMap m;
        m.insert("type", seg.type);
        m.insert("vaHex", formatHex64(seg.virtualAddress));
        m.insert("offset", static_cast<qulonglong>(seg.fileOffset));
        m.insert("offsetHex", formatHex64(seg.fileOffset));
        m.insert("fileSize", static_cast<qulonglong>(seg.fileSize));
        m.insert("sizeHuman", formatFileSize(seg.fileSize));
        m.insert("memSize", static_cast<qulonglong>(seg.memSize));
        m.insert("permissions", seg.permissions());
        m.insert("writable", seg.writable);
        m.insert("executable", seg.executable);
        list.append(m);
    }
    return list;
}

QVariantList Backend::entropyProfile() const {
    QVariantList list;
    list.reserve(m_parsed.entropyProfile.size());
    for (double v : m_parsed.entropyProfile)
        list.append(v);
    return list;
}

QJsonObject Backend::toJsonObject() const {
    QJsonObject root = QJsonObject::fromVariantMap(summary());
    QJsonArray mits;
    for (const auto &item : mitigations())
        mits.append(QJsonObject::fromVariantMap(item.toMap()));
    root.insert("mitigations", mits);

    QJsonArray secs;
    for (const auto &item : sections())
        secs.append(QJsonObject::fromVariantMap(item.toMap()));
    root.insert("sections", secs);

    QJsonArray finds;
    for (const auto &item : findings())
        finds.append(QJsonObject::fromVariantMap(item.toMap()));
    root.insert("findings", finds);

    return root;
}
