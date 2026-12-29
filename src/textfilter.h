#pragma once

#include <QRegularExpression>
#include <QString>

// A case-insensitive text filter for the --filter option and the GUI search
// fields. A plain word matches as a substring, and regular-expression
// metacharacters work too, so "gets|system" or "lib.\\.so" find what you mean.
// An invalid pattern (a stray "(") falls back to a literal substring, so the
// list never silently empties while you are still typing it.
class TextFilter {
public:
    TextFilter() = default;
    explicit TextFilter(const QString &pattern) : m_pattern(pattern.trimmed()) {
        if (m_pattern.isEmpty())
            return;
        QRegularExpression re(m_pattern, QRegularExpression::CaseInsensitiveOption);
        if (re.isValid()) {
            re.optimize();
            m_regex = re;
            m_usesRegex = true;
        }
    }

    bool isEmpty() const { return m_pattern.isEmpty(); }
    const QString &pattern() const { return m_pattern; }

    bool matches(const QString &text) const {
        if (m_pattern.isEmpty())
            return true;
        if (m_usesRegex)
            return m_regex.match(text).hasMatch();
        return text.contains(m_pattern, Qt::CaseInsensitive);
    }

    // True when any of the fields matches, or the filter is empty.
    bool matchesAny(std::initializer_list<QString> fields) const {
        if (m_pattern.isEmpty())
            return true;
        for (const QString &field : fields)
            if (matches(field))
                return true;
        return false;
    }

private:
    QString m_pattern;
    QRegularExpression m_regex;
    bool m_usesRegex = false;
};
