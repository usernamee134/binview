#include "backend.h"

#include "textfilter.h"

#include <QClipboard>
#include <QDir>
#include <QFileInfo>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>
#include <QUrl>
#include <algorithm>
#include <cstring>

namespace {

constexpr int kBytesPerRow = 16;
constexpr int kMaxFilteredRows = 2500;
constexpr int kReloadDebounceMs = 200;
constexpr int kMissingFilePollMs = 500;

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

bool isHexDigit(QChar ch) {
    const char16_t u = ch.unicode();
    return (u >= '0' && u <= '9') || (u >= 'a' && u <= 'f') || (u >= 'A' && u <= 'F');
}

bool parseHexAddress(const QString &expr, uint64_t *out) {
    QString s = expr.trimmed();
    if (s.startsWith(QLatin1String("0x"), Qt::CaseInsensitive))
        s = s.mid(2);
    if (s.isEmpty())
        return false;
    for (QChar ch : s) {
        if (!isHexDigit(ch))
            return false;
    }
    bool ok = false;
    const uint64_t val = static_cast<uint64_t>(s.toULongLong(&ok, 16));
    if (!ok)
        return false;
    *out = val;
    return true;
}

// Parse either a hex byte pattern with optional ?? wildcards ("7f 45 ?? 46")
// or an ASCII string pattern (quoted "\"ELF\"" or any non-hex text).
bool parseSearchPattern(const QString &query, QVector<int> *patternOut) {
    patternOut->clear();
    const QString trimmed = query.trimmed();
    if (trimmed.isEmpty())
        return false;

    if (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.size() >= 2) {
        const QByteArray utf8 = trimmed.mid(1, trimmed.size() - 2).toUtf8();
        for (char c : utf8)
            patternOut->append(static_cast<unsigned char>(c));
        return !patternOut->isEmpty();
    }

    if (trimmed.startsWith("text:", Qt::CaseInsensitive)) {
        const QByteArray utf8 = trimmed.mid(5).toUtf8();
        for (char c : utf8)
            patternOut->append(static_cast<unsigned char>(c));
        return !patternOut->isEmpty();
    }

    // Try interpreting tokens as hex bytes (with ?? wildcard).
    const QStringList tokens = trimmed.split(' ', Qt::SkipEmptyParts);
    bool allHexTokens = !tokens.isEmpty();
    QVector<int> hexPat;
    for (const QString &tok : tokens) {
        if (tok == "??" || tok == "?") {
            hexPat.append(-1);
            continue;
        }
        QString clean = tok.startsWith("0x", Qt::CaseInsensitive) ? tok.mid(2) : tok;
        if (clean.size() != 2 || !isHexDigit(clean[0]) || !isHexDigit(clean[1])) {
            allHexTokens = false;
            break;
        }
        bool ok = false;
        const int byteVal = clean.toInt(&ok, 16);
        if (!ok || byteVal < 0 || byteVal > 255) {
            allHexTokens = false;
            break;
        }
        hexPat.append(byteVal);
    }

    if (allHexTokens && !hexPat.isEmpty()) {
        *patternOut = hexPat;
        return true;
    }

    // Fallback: treat query as literal ASCII/UTF-8 text search.
    const QByteArray utf8 = trimmed.toUtf8();
    for (char c : utf8)
        patternOut->append(static_cast<unsigned char>(c));
    return !patternOut->isEmpty();
}

bool matchAt(const uint8_t *data, size_t pos, const QVector<int> &pattern) {
    for (int i = 0; i < pattern.size(); ++i) {
        if (pattern[i] >= 0 && data[pos + static_cast<size_t>(i)] != static_cast<uint8_t>(pattern[i]))
            return false;
    }
    return true;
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
    const int rows = rowCount();
    const uint64_t row = offset / kBytesPerRow;
    const int nextRow = (m_size > 0 && offset < m_size && row < static_cast<uint64_t>(rows))
                            ? static_cast<int>(row)
                            : -1;
    if (nextRow == m_highlightRow)
        return;
    const int prevRow = m_highlightRow;
    m_highlightRow = nextRow;
    if (prevRow >= 0 && prevRow < rows)
        emit dataChanged(index(prevRow), index(prevRow), {HighlightedRole});
    if (nextRow >= 0 && nextRow < rows)
        emit dataChanged(index(nextRow), index(nextRow), {HighlightedRole});
    emit highlightChanged();
}

int HexModel::rowCount(const QModelIndex &parent) const {
    if (parent.isValid() || !m_data || m_size == 0)
        return 0;
    const uint64_t rows = (static_cast<uint64_t>(m_size) - 1) / kBytesPerRow + 1;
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
    case VaHexRole: {
        uint64_t va = 0;
        if (m_meta && m_meta->offsetToVa(off, &va))
            return QString("%1").arg(va, 8, 16, QChar('0'));
        return QStringLiteral("--------");
    }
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
        {VaHexRole, "vaHex"},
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

Backend::Backend(FilePicker *picker, const QString &recentPath, QObject *parent)
    : QObject(parent),
      m_picker(picker),
      m_recentPath(recentPath.isEmpty() ? QDir::homePath() + "/.local/share/binview/recent.json" : recentPath) {
    if (m_picker) {
        connect(m_picker, &FilePicker::fileSelected, this, [this](const QString &path) {
            openFile(path);
        });
        connect(m_picker, &FilePicker::failed, this, [this](const QString &msg) {
            setError(msg);
        });
    }

    m_reloadDebounce.setSingleShot(true);
    connect(&m_watcher, &QFileSystemWatcher::fileChanged, this, [this] { m_reloadDebounce.start(kReloadDebounceMs); });
    connect(&m_reloadDebounce, &QTimer::timeout, this, [this] {
        const QString path = m_parsed.filePath;
        if (path.isEmpty())
            return;
        if (QFileInfo::exists(path))
            reload();
        // The watch died with the deleted inode, so nothing will announce the
        // rebuilt file: "make clean && make" has to be polled for.
        if (!QFileInfo::exists(path))
            m_reloadDebounce.start(kMissingFilePollMs);
    });

    loadRecentFiles();
}

Backend::~Backend() {
    unmapFile();
}

const uint8_t *Backend::rawData() const {
    if (m_mapped)
        return reinterpret_cast<const uint8_t *>(m_mapped);
    if (!m_buffer.isEmpty())
        return reinterpret_cast<const uint8_t *>(m_buffer.constData());
    return nullptr;
}

void Backend::unmapFile() {
    clearDisassembly();
    m_reloadDebounce.stop();
    m_hexModel.setDataSource(nullptr, 0, nullptr);
    if (m_mapped && m_file.isOpen()) {
        m_file.unmap(m_mapped);
        m_mapped = nullptr;
    }
    m_mappedSize = 0;
    if (m_file.isOpen())
        m_file.close();
    m_buffer.clear();
    m_hasSearchMatch = false;
    m_lastSearchOffset = 0;
}

bool Backend::openFile(const QString &path) {
    // Not trimmed: "a.out " is a valid name, and a different file from "a.out".
    if (path.isEmpty())
        return false;

    QFileInfo info(path);
    if (!info.exists() || !info.isFile()) {
        setError(tr("File not found: %1").arg(path));
        return false;
    }

    const QString absPath = info.absoluteFilePath();
    if (absPath != m_parsed.filePath) {
        QFile probe(absPath);
        if (!probe.open(QIODevice::ReadOnly)) {
            setError(tr("Could not open %1: %2").arg(info.fileName(), probe.errorString()));
            return false;
        }
        if (probe.size() <= 0) {
            setError(tr("File is empty: %1").arg(info.fileName()));
            return false;
        }
    }

    // Keeps the path and the watch: a linker truncates its output before it
    // writes it, and the reload that follows must still find the file.
    auto clearLoadedState = [this, &absPath]() {
        m_parsed = ParsedBinary{};
        m_parsed.filePath = absPath;
        m_filteredSymbols.clear();
        m_filteredStrings.clear();
        if (!m_watcher.files().contains(absPath))
            m_watcher.addPath(absPath);
        emit symbolsFilterChanged();
        emit stringsFilterChanged();
        emit binaryChanged();
    };

    unmapFile();

    // Re-arm the watch before reading. Done after the parse, it would discard
    // the event of any write that landed while the parse was running.
    if (!m_watcher.files().isEmpty())
        m_watcher.removePaths(m_watcher.files());
    m_watcher.addPath(absPath);

    m_file.setFileName(absPath);
    if (!m_file.open(QIODevice::ReadOnly)) {
        const QString errStr = m_file.errorString();
        clearLoadedState();
        setError(tr("Could not open %1: %2").arg(info.fileName(), errStr));
        return false;
    }

    const qint64 sz = m_file.size();
    if (sz <= 0) {
        unmapFile();
        clearLoadedState();
        setError(tr("File is empty: %1").arg(info.fileName()));
        return false;
    }

    const uint8_t *ptr = nullptr;
    // Touching a mapped page past the end of a file that was truncated after the
    // mapping raises SIGBUS, and rebuilding an open binary does exactly that. A
    // private copy cannot be pulled away. Only files too large to copy are
    // still mapped, and those keep that risk.
    if (sz > kMaxBufferedBytes)
        m_mapped = m_file.map(0, sz);
    if (m_mapped) {
        ptr = reinterpret_cast<const uint8_t *>(m_mapped);
        m_mappedSize = static_cast<size_t>(sz);
    } else {
        m_buffer = m_file.read(sz);
        if (m_buffer.isEmpty()) {
            unmapFile();
            clearLoadedState();
            setError(tr("File is empty: %1").arg(info.fileName()));
            return false;
        }
        ptr = reinterpret_cast<const uint8_t *>(m_buffer.constData());
        m_mappedSize = static_cast<size_t>(m_buffer.size());
    }

    m_parsed = BinaryParser::parseMemory(ptr, m_mappedSize, absPath, m_minStringLength);
    if (!m_parsed.valid) {
        setError(m_parsed.error);
    } else {
        setStatus(tr("Loaded %1 (%2, %3)").arg(m_parsed.fileName, m_parsed.format, formatFileSize(m_parsed.fileSize)));
    }

    m_hexModel.setDataSource(ptr, m_mappedSize, &m_parsed);
    rebuildFilteredSymbols();
    rebuildFilteredStrings();
    if (m_recordsRecentFiles)
        recordRecentFile(absPath);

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
    const int clamped = std::clamp(tab, 0, 5);
    if (clamped != m_activeTab) {
        m_activeTab = clamped;
        emit activeTabChanged();
    }
}

void Backend::jumpToOffset(qulonglong offset) {
    if (m_mappedSize == 0)
        return;
    if (offset >= m_mappedSize) {
        setError(tr("Offset %1 is outside file size.").arg(formatHex64(offset)));
        return;
    }
    const int rows = m_hexModel.rowCount();
    if (rows <= 0)
        return;
    const uint64_t row = offset / kBytesPerRow;
    if (row >= static_cast<uint64_t>(rows)) {
        m_hexModel.setHighlightOffset(offset);
        setActiveTab(4);
        setError(tr("Offset %1 exceeds the hex view row limit.").arg(formatHex64(offset)));
        return;
    }
    m_hexModel.setHighlightOffset(offset);
    m_hexJumpRow = static_cast<int>(row);
    setActiveTab(4);
    emit hexJumpRequested(m_hexJumpRow);
}

bool Backend::jumpToAddress(const QString &expr) {
    if (m_mappedSize == 0)
        return false;
    const QString s = expr.trimmed();
    if (s.isEmpty())
        return false;

    uint64_t value = 0;
    if (!parseHexAddress(s, &value)) {
        setError(tr("Invalid offset or virtual address: %1").arg(expr));
        return false;
    }

    uint64_t fileOff = 0;
    if (m_parsed.vaToOffset(value, &fileOff) && fileOff < m_mappedSize) {
        jumpToOffset(fileOff);
        if (fileOff / kBytesPerRow < static_cast<uint64_t>(m_hexModel.rowCount()))
            setStatus(tr("Jumped to VA %1 (offset %2)").arg(formatHex64(value), formatHex64(fileOff)));
        return true;
    }
    if (value < m_mappedSize) {
        jumpToOffset(value);
        if (value / kBytesPerRow < static_cast<uint64_t>(m_hexModel.rowCount()))
            setStatus(tr("Jumped to file offset %1").arg(formatHex64(value)));
        return true;
    }
    setError(tr("Address %1 is outside mapped sections and file size.").arg(formatHex64(value)));
    return false;
}

bool Backend::searchHex(const QString &query, bool backwards) {
    const uint8_t *ptr = rawData();
    if (!ptr || m_mappedSize == 0)
        return false;

    QVector<int> pattern;
    if (!parseSearchPattern(query, &pattern)) {
        setError(tr("Enter a hex pattern (e.g. 7f 45 ?? 46) or text to search."));
        return false;
    }
    const size_t patLen = static_cast<size_t>(pattern.size());
    if (patLen > m_mappedSize) {
        setError(tr("Pattern is larger than the file."));
        return false;
    }

    const size_t maxStart = m_mappedSize - patLen;
    size_t startPos = 0;
    const bool sameQuery = m_hasSearchMatch && (query.trimmed() == m_lastSearchQuery);

    if (!backwards) {
        startPos = sameQuery
                       ? (m_lastSearchOffset < maxStart
                              ? static_cast<size_t>(m_lastSearchOffset) + 1
                              : maxStart + 1)
                       : 0;
        for (size_t i = startPos; i <= maxStart; ++i) {
            if (matchAt(ptr, i, pattern)) {
                m_hasSearchMatch = true;
                m_lastSearchQuery = query.trimmed();
                m_lastSearchOffset = i;
                emit searchChanged();
                jumpToOffset(i);
                setStatus(tr("Match at offset %1").arg(formatHex64(i)));
                return true;
            }
        }
        // Wrap around from offset 0.
        for (size_t i = 0; i < startPos && i <= maxStart; ++i) {
            if (matchAt(ptr, i, pattern)) {
                m_hasSearchMatch = true;
                m_lastSearchQuery = query.trimmed();
                m_lastSearchOffset = i;
                emit searchChanged();
                jumpToOffset(i);
                setStatus(tr("Match at offset %1 (wrapped)").arg(formatHex64(i)));
                return true;
            }
        }
    } else {
        size_t pos = sameQuery && m_lastSearchOffset > 0
                         ? std::min(static_cast<size_t>(m_lastSearchOffset) - 1, maxStart)
                         : maxStart;
        for (size_t step = 0; step <= maxStart; ++step) {
            if (matchAt(ptr, pos, pattern)) {
                m_hasSearchMatch = true;
                m_lastSearchQuery = query.trimmed();
                m_lastSearchOffset = pos;
                emit searchChanged();
                jumpToOffset(pos);
                setStatus(tr("Match at offset %1").arg(formatHex64(pos)));
                return true;
            }
            pos = (pos == 0) ? maxStart : (pos - 1);
        }
    }

    setError(tr("No match found for \"%1\".").arg(query.trimmed()));
    return false;
}

QVariantMap Backend::inspectOffset(qulonglong offset) const {
    QVariantMap out;
    const uint8_t *ptr = rawData();
    if (!ptr || offset >= m_mappedSize)
        return out;

    const size_t avail = m_mappedSize - static_cast<size_t>(offset);
    const uint8_t *p = ptr + offset;

    out.insert("offsetHex", formatHex64(offset));
    uint64_t va = 0;
    out.insert("vaHex", m_parsed.offsetToVa(offset, &va) ? formatHex64(va) : QString("—"));
    const QString sec = m_parsed.sectionForOffset(offset);
    out.insert("section", sec.isEmpty() ? QString("—") : sec);

    out.insert("u8", QString::number(p[0]));
    out.insert("i8", QString::number(static_cast<int8_t>(p[0])));
    out.insert("bin8", QString("%1").arg(p[0], 8, 2, QChar('0')));

    if (avail >= 2) {
        const uint16_t le16 = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
        const uint16_t be16 = (static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]);
        out.insert("u16LE", QString::number(le16));
        out.insert("i16LE", QString::number(static_cast<int16_t>(le16)));
        out.insert("u16BE", QString::number(be16));
    }
    if (avail >= 4) {
        const uint32_t le32 = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8)
                            | (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
        const uint32_t be32 = (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16)
                            | (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
        float f32 = 0.0f;
        std::memcpy(&f32, &le32, 4);
        out.insert("u32LE", QString::number(le32) + " (0x" + QString::number(le32, 16) + ")");
        out.insert("i32LE", QString::number(static_cast<int32_t>(le32)));
        out.insert("u32BE", QString::number(be32));
        out.insert("f32LE", QString::number(f32, 'g', 7));
    }
    if (avail >= 8) {
        uint64_t le64 = 0, be64 = 0;
        for (int i = 0; i < 8; ++i) {
            le64 |= static_cast<uint64_t>(p[i]) << (i * 8);
            be64 = (be64 << 8) | static_cast<uint64_t>(p[i]);
        }
        double f64 = 0.0;
        std::memcpy(&f64, &le64, 8);
        out.insert("u64LE", QString("0x%1").arg(le64, 0, 16));
        out.insert("i64LE", QString::number(static_cast<qint64>(le64)));
        out.insert("u64BE", QString("0x%1").arg(be64, 0, 16));
        out.insert("f64LE", QString::number(f64, 'g', 10));
    }
    return out;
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

void Backend::loadRecentFiles() {
    m_recentFiles.clear();
    QFile f(m_recentPath);
    if (!f.open(QIODevice::ReadOnly))
        return;
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isArray())
        return;
    for (const auto &v : doc.array()) {
        const QString p = v.toString();
        if (!p.isEmpty() && QFileInfo::exists(p) && !m_recentFiles.contains(p))
            m_recentFiles.append(p);
    }
}

void Backend::saveRecentFiles() const {
    if (m_recentPath.isEmpty())
        return;
    QDir().mkpath(QFileInfo(m_recentPath).absolutePath());
    QJsonArray arr;
    for (const QString &p : m_recentFiles)
        arr.append(p);
    QSaveFile f(m_recentPath);
    if (f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        f.write(QJsonDocument(arr).toJson(QJsonDocument::Indented));
        f.commit();
    }
}

void Backend::recordRecentFile(const QString &path) {
    m_recentFiles.removeAll(path);
    m_recentFiles.prepend(path);
    while (m_recentFiles.size() > 8)
        m_recentFiles.removeLast();
    saveRecentFiles();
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
    const TextFilter needle(m_symbolFilter);
    for (const auto &sym : m_parsed.symbols) {
        if (m_symbolKindFilter != "All" && sym.kind != m_symbolKindFilter)
            continue;
        if (!needle.matchesAny({sym.name, sym.rawName, sym.library, sym.section}))
            continue;
        QVariantMap map;
        map.insert("name", sym.name);
        map.insert("rawName", sym.rawName);
        map.insert("library", sym.library);
        map.insert("kind", sym.kind);
        map.insert("type", sym.type);
        map.insert("binding", sym.binding);
        map.insert("section", sym.section);
        map.insert("address", static_cast<qulonglong>(sym.address));
        map.insert("addressHex", sym.address != 0 ? formatHex64(sym.address) : QString("—"));
        map.insert("size", static_cast<qulonglong>(sym.size));
        map.insert("gotHex", sym.gotAddress != 0 ? formatHex64(sym.gotAddress) : QString());
        map.insert("pltHex", sym.pltAddress != 0 ? formatHex64(sym.pltAddress) : QString());
        map.insert("risk", sym.risk);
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
    if (const uint8_t *ptr = rawData(); ptr && m_mappedSize > 0) {
        m_parsed.strings = BinaryParser::extractStrings(ptr, m_mappedSize, m_parsed, m_minStringLength);
        m_disassembler.reset(); // It refers to strings by index
    }
    // Not binaryChanged: the file is the same, and the views answer that signal
    // by dropping the hex selection.
    rebuildFilteredStrings();
}

void Backend::rebuildFilteredStrings() {
    m_filteredStrings.clear();
    const TextFilter needle(m_stringFilter);
    for (const auto &s : m_parsed.strings) {
        if (m_stringEncodingFilter != "All" && s.encoding != m_stringEncodingFilter)
            continue;
        if (!needle.matchesAny({s.value, s.section}))
            continue;
        QVariantMap map;
        map.insert("fileOffset", static_cast<qulonglong>(s.fileOffset));
        map.insert("offsetHex", formatHex64(s.fileOffset));
        map.insert("vaHex", s.virtualAddress != 0 ? formatHex64(s.virtualAddress) : QString("—"));
        map.insert("section", s.section.isEmpty() ? QString("—") : s.section);
        map.insert("encoding", s.encoding);
        map.insert("value", s.value);
        QStringList references;
        for (uint64_t from : s.references)
            references.append(formatHex64(from));
        map.insert("xrefs", references);
        map.insert("xrefCount", s.referenceCount);
        m_filteredStrings.append(map);
        if (m_filteredStrings.size() >= kMaxFilteredRows)
            break;
    }
    emit stringsFilterChanged();
}

bool Backend::disassemble(const QString &expr) {
    if (!m_parsed.valid)
        return false;
    uint64_t address = 0;
    if (!disassembler().resolve(expr, &address)) {
        setError(tr("No function or address: %1").arg(expr));
        return false;
    }
    if (!m_disassembly.isEmpty() && address != m_disassemblyAddress) {
        m_disassemblyHistory.append(m_disassemblyAddress);
        if (m_disassemblyHistory.size() > 100)
            m_disassemblyHistory.removeFirst();
    }
    showDisassembly(address);
    setActiveTab(5);
    return m_disassemblyError.isEmpty();
}

void Backend::disassembleBack() {
    if (!m_disassemblyHistory.isEmpty())
        showDisassembly(m_disassemblyHistory.takeLast());
}

void Backend::showReferences(const QString &expr) {
    m_references.clear();
    m_referencesTitle.clear();
    m_referencesError.clear();
    uint64_t address = 0;
    if (!m_parsed.valid) {
        m_referencesError = tr("No file is open.");
    } else if (!disassembler().resolveReferenced(expr, &address)) {
        m_referencesError = tr("No function, import, string or address: %1").arg(expr);
    } else {
        const ReferenceList list = disassembler().references(address);
        m_referencesTitle = list.title;
        m_referencesError = list.error;
        for (const auto &ref : list.references)
            m_references.append(QVariantMap{{"addressHex", formatHex64(ref.address)},
                                            {"kind", ref.kindName()},
                                            {"place", ref.place}});
        if (list.truncated)
            m_referencesTitle += QStringLiteral(" (more follow)");
    }
    emit referencesChanged();
    emit referencesReady();
}

const Disassembler &Backend::disassembler() {
    if (!m_disassembler)
        m_disassembler = std::make_unique<Disassembler>(rawData(), m_mappedSize, m_parsed);
    return *m_disassembler;
}

void Backend::showDisassembly(uint64_t address) {
    const Disassembly d = disassembler().disassemble(address);
    m_disassemblyAddress = address;
    m_disassemblyTitle = d.title;
    m_disassemblyError = d.error;
    m_disassembly.clear();
    for (const auto &line : d.lines) {
        m_disassembly.append(QVariantMap{
            {"address", static_cast<qulonglong>(line.address)},
            {"addressHex", formatHex64(line.address)},
            {"bytes", QString::fromLatin1(line.bytes.toHex(' '))},
            {"text", line.text},
            {"label", line.label},
            {"comment", line.comment},
            {"targetHex", line.target != 0 ? formatHex64(line.target) : QString()}});
    }
    emit disassemblyChanged();
}

void Backend::clearDisassembly() {
    m_disassembler.reset(); // It points into the file and the parse result
    if (m_disassemblyTitle.isEmpty())
        return;
    m_disassembly.clear();
    m_disassemblyTitle.clear();
    m_disassemblyError.clear();
    m_disassemblyAddress = 0;
    m_disassemblyHistory.clear();
    emit disassemblyChanged();
    if (!m_references.isEmpty() || !m_referencesTitle.isEmpty() || !m_referencesError.isEmpty()) {
        m_references.clear();
        m_referencesTitle.clear();
        m_referencesError.clear();
        emit referencesChanged();
    }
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
    m.insert("buildId", m_parsed.buildId);
    m.insert("abiTag", m_parsed.abiTag);
    m.insert("isaLevel", m_parsed.isaLevel);
    m.insert("compileTime", m_parsed.compileTime);
    m.insert("imphash", m_parsed.imphash);
    m.insert("toolchain", m_parsed.toolchain);
    if (m_parsed.valid && m_parsed.format.startsWith(QLatin1String("ELF")))
        m.insert("stripped", m_parsed.stripped);
    else
        m.insert("stripped", QVariant());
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
