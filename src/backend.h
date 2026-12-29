#pragma once

#include <QAbstractListModel>
#include <QByteArray>
#include <QFile>
#include <QFileSystemWatcher>
#include <QJsonObject>
#include <QObject>
#include <QStringList>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>
#include <memory>

#include "binaryparser.h"
#include "disassembler.h"
#include "filepicker.h"

class HexModel : public QAbstractListModel {
    Q_OBJECT
    Q_PROPERTY(int highlightRow READ highlightRow NOTIFY highlightChanged)

public:
    enum Roles {
        OffsetRole = Qt::UserRole + 1,
        OffsetHexRole,
        VaHexRole,
        HexBytesRole,
        AsciiRole,
        SectionRole,
        HighlightedRole
    };

    explicit HexModel(QObject *parent = nullptr) : QAbstractListModel(parent) {}

    void setDataSource(const uint8_t *data, size_t size, const ParsedBinary *meta);
    void setHighlightOffset(uint64_t offset);
    int highlightRow() const { return m_highlightRow; }

    int rowCount(const QModelIndex &parent = QModelIndex()) const override;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    QString formatSlice(uint64_t offset, size_t length, const QString &style) const;

signals:
    void highlightChanged();

private:
    const uint8_t *m_data = nullptr;
    size_t m_size = 0;
    const ParsedBinary *m_meta = nullptr;
    int m_highlightRow = -1;
};

class Backend : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool loaded READ loaded NOTIFY binaryChanged)
    Q_PROPERTY(QVariantMap summary READ summary NOTIFY binaryChanged)
    Q_PROPERTY(QVariantList mitigations READ mitigations NOTIFY binaryChanged)
    Q_PROPERTY(QVariantList findings READ findings NOTIFY binaryChanged)
    Q_PROPERTY(QVariantList sections READ sections NOTIFY binaryChanged)
    Q_PROPERTY(QVariantList segments READ segments NOTIFY binaryChanged)
    Q_PROPERTY(QVariantList entropyProfile READ entropyProfile NOTIFY binaryChanged)
    Q_PROPERTY(QVariantList filteredSymbols READ filteredSymbols NOTIFY symbolsFilterChanged)
    Q_PROPERTY(int totalSymbolCount READ totalSymbolCount NOTIFY binaryChanged)
    Q_PROPERTY(QVariantList filteredStrings READ filteredStrings NOTIFY stringsFilterChanged)
    Q_PROPERTY(int totalStringCount READ totalStringCount NOTIFY stringsFilterChanged)
    Q_PROPERTY(HexModel *hexModel READ hexModel CONSTANT)
    Q_PROPERTY(int activeTab READ activeTab WRITE setActiveTab NOTIFY activeTabChanged)
    Q_PROPERTY(int hexJumpRow READ hexJumpRow NOTIFY hexJumpRequested)
    Q_PROPERTY(qulonglong lastSearchOffset READ lastSearchOffset NOTIFY searchChanged)
    Q_PROPERTY(QString symbolFilter READ symbolFilter WRITE setSymbolFilter NOTIFY symbolsFilterChanged)
    QString symbolKindFilter() const { return m_symbolKindFilter; }
    Q_PROPERTY(QString symbolKindFilter READ symbolKindFilter WRITE setSymbolKindFilter NOTIFY symbolsFilterChanged)
    Q_PROPERTY(QString stringFilter READ stringFilter WRITE setStringFilter NOTIFY stringsFilterChanged)
    Q_PROPERTY(QString stringEncodingFilter READ stringEncodingFilter WRITE setStringEncodingFilter NOTIFY stringsFilterChanged)
    Q_PROPERTY(int minStringLength READ minStringLength WRITE setMinStringLength NOTIFY stringsFilterChanged)
    Q_PROPERTY(QVariantList disassembly READ disassembly NOTIFY disassemblyChanged)
    Q_PROPERTY(QString disassemblyTitle READ disassemblyTitle NOTIFY disassemblyChanged)
    Q_PROPERTY(QString disassemblyError READ disassemblyError NOTIFY disassemblyChanged)
    Q_PROPERTY(bool canDisassembleBack READ canDisassembleBack NOTIFY disassemblyChanged)
    Q_PROPERTY(QVariantList references READ references NOTIFY referencesChanged)
    Q_PROPERTY(QString referencesTitle READ referencesTitle NOTIFY referencesChanged)
    Q_PROPERTY(QString referencesError READ referencesError NOTIFY referencesChanged)
    Q_PROPERTY(QStringList recentFiles READ recentFiles NOTIFY recentFilesChanged)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY feedbackChanged)
    Q_PROPERTY(QString statusMessage READ statusMessage NOTIFY feedbackChanged)

public:
    // Files up to this size are read into memory instead of being mapped.
    static constexpr qint64 kMaxBufferedBytes = 512LL * 1024 * 1024;

    explicit Backend(FilePicker *picker = nullptr, const QString &recentPath = {}, QObject *parent = nullptr);
    ~Backend() override;

    // The recent-file list belongs to the GUI; one-shot CLI runs turn this off.
    void setRecordsRecentFiles(bool on) { m_recordsRecentFiles = on; }

    bool loaded() const { return m_parsed.valid; }
    QVariantMap summary() const;
    QVariantList mitigations() const;
    QVariantList findings() const;
    QVariantList sections() const;
    QVariantList segments() const;
    QVariantList entropyProfile() const;
    QVariantList filteredSymbols() const { return m_filteredSymbols; }
    int totalSymbolCount() const { return m_parsed.symbols.size(); }
    QVariantList filteredStrings() const { return m_filteredStrings; }
    int totalStringCount() const { return m_parsed.strings.size(); }
    HexModel *hexModel() { return &m_hexModel; }

    int activeTab() const { return m_activeTab; }
    void setActiveTab(int tab);
    int hexJumpRow() const { return m_hexJumpRow; }
    qulonglong lastSearchOffset() const { return m_lastSearchOffset; }

    QString symbolFilter() const { return m_symbolFilter; }
    void setSymbolFilter(const QString &filter);
    void setSymbolKindFilter(const QString &kind);

    QString stringFilter() const { return m_stringFilter; }
    void setStringFilter(const QString &filter);
    QString stringEncodingFilter() const { return m_stringEncodingFilter; }
    void setStringEncodingFilter(const QString &enc);
    int minStringLength() const { return m_minStringLength; }
    void setMinStringLength(int len);

    QVariantList disassembly() const { return m_disassembly; }
    QString disassemblyTitle() const { return m_disassemblyTitle; }
    QString disassemblyError() const { return m_disassemblyError; }
    bool canDisassembleBack() const { return !m_disassemblyHistory.isEmpty(); }
    QVariantList references() const { return m_references; }
    QString referencesTitle() const { return m_referencesTitle; }
    QString referencesError() const { return m_referencesError; }

    QStringList recentFiles() const { return m_recentFiles; }
    QString errorMessage() const { return m_errorMessage; }
    QString statusMessage() const { return m_statusMessage; }

    Q_INVOKABLE bool openFile(const QString &path);
    Q_INVOKABLE bool openUrl(const QString &urlOrPath);
    Q_INVOKABLE void openFileDialog();
    Q_INVOKABLE bool reload();
    Q_INVOKABLE void jumpToOffset(qulonglong offset);
    Q_INVOKABLE bool jumpToAddress(const QString &expr);
    Q_INVOKABLE bool searchHex(const QString &query, bool backwards = false);
    Q_INVOKABLE QVariantMap inspectOffset(qulonglong offset) const;
    Q_INVOKABLE bool disassemble(const QString &expr);
    Q_INVOKABLE void disassembleBack();
    Q_INVOKABLE void showReferences(const QString &expr);
    Q_INVOKABLE void copyText(const QString &text, const QString &label = {});
    Q_INVOKABLE void copyHexRow(int row, const QString &style);
    Q_INVOKABLE void copyJsonSummary();
    Q_INVOKABLE void clearFeedback();

    QJsonObject toJsonObject() const;
    const ParsedBinary &parsed() const { return m_parsed; }
    const uint8_t *rawData() const;
    size_t rawSize() const { return m_mappedSize; }

signals:
    void binaryChanged();
    void symbolsFilterChanged();
    void stringsFilterChanged();
    void activeTabChanged();
    void hexJumpRequested(int row);
    void searchChanged();
    void disassemblyChanged();
    void referencesChanged();
    void referencesReady();
    void recentFilesChanged();
    void feedbackChanged();

private:
    void unmapFile();
    void rebuildFilteredSymbols();
    void rebuildFilteredStrings();
    const Disassembler &disassembler();
    void showDisassembly(uint64_t address);
    void clearDisassembly();
    void loadRecentFiles();
    void saveRecentFiles() const;
    void recordRecentFile(const QString &path);
    void setError(const QString &msg);
    void setStatus(const QString &msg);

    FilePicker *m_picker = nullptr;
    QString m_recentPath;
    bool m_recordsRecentFiles = true;
    QFile m_file;
    uchar *m_mapped = nullptr;
    size_t m_mappedSize = 0;
    QByteArray m_buffer;

    ParsedBinary m_parsed;
    HexModel m_hexModel;

    QFileSystemWatcher m_watcher;
    QTimer m_reloadDebounce;

    int m_activeTab = 0;
    int m_hexJumpRow = 0;
    qulonglong m_lastSearchOffset = 0;
    bool m_hasSearchMatch = false;
    QString m_lastSearchQuery;

    QString m_symbolFilter;
    QString m_symbolKindFilter = "All";
    QVariantList m_filteredSymbols;

    QString m_stringFilter;
    QString m_stringEncodingFilter = "All";
    int m_minStringLength = 4;
    QVariantList m_filteredStrings;

    // Built on first use: most sessions never open the tab.
    std::unique_ptr<Disassembler> m_disassembler;
    QVariantList m_disassembly;
    QString m_disassemblyTitle;
    QString m_disassemblyError;
    uint64_t m_disassemblyAddress = 0;
    QVector<uint64_t> m_disassemblyHistory;
    QVariantList m_references;
    QString m_referencesTitle;
    QString m_referencesError;

    QStringList m_recentFiles;
    QString m_errorMessage;
    QString m_statusMessage;
};
