#include "forensics/ExchangeCanonical.h"

#include <QChar>
#include <QMap>
#include <QStringConverter>
#include <QVector>

#include <algorithm>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>

namespace fs {
namespace {

constexpr int kMaxBytes = 16 * 1024 * 1024;
constexpr int kMaxDepth = 32;
constexpr int kMaxNodes = 60000;
constexpr int kMaxStringBytes = 64 * 1024;

struct JsonNode {
    enum class Kind { Null,
                      Bool,
                      Int,
                      UInt,
                      Double,
                      String,
                      Array,
                      Object };
    Kind kind = Kind::Null;
    bool boolean = false;
    qint64 signedInt = 0;
    quint64 unsignedInt = 0;
    double number = 0.0;
    QString string;
    QVector<JsonNode> array;
    QMap<QString, JsonNode> object;
};

bool hexDigit(char c, int &value)
{
    if (c >= '0' && c <= '9') {
        value = c - '0';
        return true;
    }
    if (c >= 'a' && c <= 'f') {
        value = c - 'a' + 10;
        return true;
    }
    if (c >= 'A' && c <= 'F') {
        value = c - 'A' + 10;
        return true;
    }
    return false;
}

bool parseDoubleToken(std::string_view token, double &out)
{
    double value = 0.0;
    const auto result = std::from_chars(token.data(), token.data() + token.size(), value);
    if (result.ec == std::errc() && result.ptr == token.data() + token.size() && std::isfinite(value)) {
        out = value;
        return true;
    }
    // Reject both overflow and underflow-to-zero/out-of-range rather than silently
    // changing an out-of-range decimal token into a rounded binary64 value.
    return false;
}

bool parseUInt64Token(std::string_view token, quint64 &out)
{
    if (token.empty())
        return false;
    quint64 value = 0;
    for (char c : token) {
        if (c < '0' || c > '9')
            return false;
        const quint64 digit = static_cast<quint64>(c - '0');
        if (value > (std::numeric_limits<quint64>::max() - digit) / 10)
            return false;
        value = value * 10 + digit;
    }
    out = value;
    return true;
}

class Parser {
public:
    explicit Parser(const QByteArray &bytes)
        : data_(bytes.constData()), size_(bytes.size())
    {
    }

    bool parse(JsonNode &root, QString &error)
    {
        if (size_ > kMaxBytes) {
            error = QStringLiteral("exchange JSON exceeds 16 MiB canonical input bound");
            return false;
        }
        if (size_ >= 3 && static_cast<unsigned char>(data_[0]) == 0xef && static_cast<unsigned char>(data_[1]) == 0xbb &&
            static_cast<unsigned char>(data_[2]) == 0xbf) {
            error = QStringLiteral("UTF-8 BOM is not permitted in exchange JSON");
            return false;
        }
        QStringDecoder decoder(QStringConverter::Utf8);
        const QString text = decoder.decode(bytesView());
        if (decoder.hasError()) {
            error = QStringLiteral("exchange JSON is not valid UTF-8");
            return false;
        }
        Q_UNUSED(text);
        skipSpace();
        if (!parseValue(root, 0, error))
            return false;
        skipSpace();
        if (position_ != size_) {
            error = QStringLiteral("trailing data after JSON value");
            return false;
        }
        return true;
    }

private:
    QByteArrayView bytesView() const { return QByteArrayView(data_, static_cast<qsizetype>(size_)); }

    void skipSpace()
    {
        while (position_ < size_) {
            const char c = data_[position_];
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
                ++position_;
            else
                break;
        }
    }

    bool parseValue(JsonNode &out, int depth, QString &error)
    {
        if (++nodes_ > kMaxNodes) {
            error = QStringLiteral("JSON node limit exceeded");
            return false;
        }
        if (depth > kMaxDepth) {
            error = QStringLiteral("JSON nesting depth limit exceeded");
            return false;
        }
        if (position_ >= size_) {
            error = QStringLiteral("unexpected end of JSON input");
            return false;
        }
        const char c = data_[position_];
        if (c == 'n') {
            if (!consumeLiteral("null"))
                return fail(error, QStringLiteral("invalid literal"));
            out.kind = JsonNode::Kind::Null;
            return true;
        }
        if (c == 't') {
            if (!consumeLiteral("true"))
                return fail(error, QStringLiteral("invalid literal"));
            out.kind = JsonNode::Kind::Bool;
            out.boolean = true;
            return true;
        }
        if (c == 'f') {
            if (!consumeLiteral("false"))
                return fail(error, QStringLiteral("invalid literal"));
            out.kind = JsonNode::Kind::Bool;
            out.boolean = false;
            return true;
        }
        if (c == '"') {
            out.kind = JsonNode::Kind::String;
            return parseString(out.string, error);
        }
        if (c == '[')
            return parseArray(out, depth, error);
        if (c == '{')
            return parseObject(out, depth, error);
        if (c == '-' || (c >= '0' && c <= '9'))
            return parseNumber(out, error);
        return fail(error, QStringLiteral("unexpected JSON token"));
    }

    bool fail(QString &error, const QString &message)
    {
        error = QStringLiteral("%1 at byte %2").arg(message).arg(position_);
        return false;
    }

    bool consumeLiteral(const char *literal)
    {
        const size_t len = std::char_traits<char>::length(literal);
        if (static_cast<size_t>(size_ - position_) < len || std::memcmp(data_ + position_, literal, len) != 0)
            return false;
        position_ += static_cast<int>(len);
        return true;
    }

    bool readHex4(unsigned int &value, QString &error)
    {
        if (position_ + 4 > size_)
            return fail(error, QStringLiteral("truncated unicode escape"));
        value = 0;
        for (int i = 0; i < 4; ++i) {
            int d = 0;
            if (!hexDigit(data_[position_ + i], d))
                return fail(error, QStringLiteral("invalid unicode escape"));
            value = (value << 4) | static_cast<unsigned int>(d);
        }
        position_ += 4;
        return true;
    }

    bool parseString(QString &out, QString &error)
    {
        Q_ASSERT(position_ < size_ && data_[position_] == '"');
        ++position_;
        out.clear();
        while (position_ < size_) {
            const char c = data_[position_];
            if (c == '"') {
                ++position_;
                if (out.toUtf8().size() > kMaxStringBytes)
                    return fail(error, QStringLiteral("JSON string exceeds 64 KiB"));
                return true;
            }
            if (static_cast<unsigned char>(c) < 0x20)
                return fail(error, QStringLiteral("unescaped control character in string"));
            if (c != '\\') {
                const int start = position_;
                while (position_ < size_ && data_[position_] != '"' && data_[position_] != '\\' &&
                       static_cast<unsigned char>(data_[position_]) >= 0x20)
                    ++position_;
                QStringDecoder decoder(QStringConverter::Utf8);
                const QString segment = decoder.decode(QByteArrayView(data_ + start, position_ - start));
                if (decoder.hasError())
                    return fail(error, QStringLiteral("invalid UTF-8 in string"));
                out += segment;
                continue;
            }
            ++position_;
            if (position_ >= size_)
                return fail(error, QStringLiteral("unterminated escape"));
            const char esc = data_[position_++];
            switch (esc) {
            case '"': out += QLatin1Char('"'); break;
            case '\\': out += QLatin1Char('\\'); break;
            case '/': out += QLatin1Char('/'); break;
            case 'b': out += QLatin1Char('\b'); break;
            case 'f': out += QLatin1Char('\f'); break;
            case 'n': out += QLatin1Char('\n'); break;
            case 'r': out += QLatin1Char('\r'); break;
            case 't': out += QLatin1Char('\t'); break;
            case 'u': {
                unsigned int code = 0;
                if (!readHex4(code, error))
                    return false;
                if (code >= 0xD800u && code <= 0xDBFFu) {
                    if (position_ + 2 > size_ || data_[position_] != '\\' || data_[position_ + 1] != 'u')
                        return fail(error, QStringLiteral("unpaired high UTF-16 surrogate"));
                    position_ += 2;
                    unsigned int low = 0;
                    if (!readHex4(low, error))
                        return false;
                    if (low < 0xDC00u || low > 0xDFFFu)
                        return fail(error, QStringLiteral("invalid low UTF-16 surrogate"));
                    out += QChar(static_cast<ushort>(code));
                    out += QChar(static_cast<ushort>(low));
                } else if (code >= 0xDC00u && code <= 0xDFFFu) {
                    return fail(error, QStringLiteral("unpaired low UTF-16 surrogate"));
                } else if (code == 0) {
                    out += QChar(0);
                } else {
                    out += QChar(static_cast<ushort>(code));
                }
                break;
            }
            default:
                return fail(error, QStringLiteral("unsupported string escape"));
            }
        }
        return fail(error, QStringLiteral("unterminated string"));
    }

    bool parseArray(JsonNode &out, int depth, QString &error)
    {
        ++position_;
        out.kind = JsonNode::Kind::Array;
        skipSpace();
        if (position_ < size_ && data_[position_] == ']') {
            ++position_;
            return true;
        }
        while (true) {
            JsonNode item;
            skipSpace();
            if (!parseValue(item, depth + 1, error))
                return false;
            out.array.append(std::move(item));
            if (out.array.size() > 16384)
                return fail(error, QStringLiteral("JSON array entry limit exceeded"));
            skipSpace();
            if (position_ >= size_)
                return fail(error, QStringLiteral("unterminated array"));
            if (data_[position_] == ',') {
                ++position_;
                continue;
            }
            if (data_[position_] == ']') {
                ++position_;
                return true;
            }
            return fail(error, QStringLiteral("expected ',' or ']'"));
        }
    }

    bool parseObject(JsonNode &out, int depth, QString &error)
    {
        ++position_;
        out.kind = JsonNode::Kind::Object;
        skipSpace();
        if (position_ < size_ && data_[position_] == '}') {
            ++position_;
            return true;
        }
        while (true) {
            skipSpace();
            if (position_ >= size_ || data_[position_] != '"')
                return fail(error, QStringLiteral("object key must be a string"));
            QString key;
            if (!parseString(key, error))
                return false;
            skipSpace();
            if (position_ >= size_ || data_[position_] != ':')
                return fail(error, QStringLiteral("expected ':' after object key"));
            ++position_;
            skipSpace();
            JsonNode value;
            if (!parseValue(value, depth + 1, error))
                return false;
            // RFC 8259 permits parsing last-wins; both v1 implementations use last-wins.
            out.object.insert(key, std::move(value));
            if (out.object.size() > 2048)
                return fail(error, QStringLiteral("JSON object field limit exceeded"));
            skipSpace();
            if (position_ >= size_)
                return fail(error, QStringLiteral("unterminated object"));
            if (data_[position_] == ',') {
                ++position_;
                continue;
            }
            if (data_[position_] == '}') {
                ++position_;
                return true;
            }
            return fail(error, QStringLiteral("expected ',' or '}'"));
        }
    }

    bool parseNumber(JsonNode &out, QString &error)
    {
        const int start = position_;
        if (data_[position_] == '-')
            ++position_;
        if (position_ >= size_)
            return fail(error, QStringLiteral("invalid number"));
        if (data_[position_] == '0') {
            ++position_;
            if (position_ < size_ && data_[position_] >= '0' && data_[position_] <= '9')
                return fail(error, QStringLiteral("leading zero in number"));
        } else if (data_[position_] >= '1' && data_[position_] <= '9') {
            while (position_ < size_ && data_[position_] >= '0' && data_[position_] <= '9')
                ++position_;
        } else {
            return fail(error, QStringLiteral("invalid number"));
        }
        bool isInteger = true;
        if (position_ < size_ && data_[position_] == '.') {
            isInteger = false;
            ++position_;
            if (position_ >= size_ || data_[position_] < '0' || data_[position_] > '9')
                return fail(error, QStringLiteral("invalid fraction"));
            while (position_ < size_ && data_[position_] >= '0' && data_[position_] <= '9')
                ++position_;
        }
        if (position_ < size_ && (data_[position_] == 'e' || data_[position_] == 'E')) {
            isInteger = false;
            ++position_;
            if (position_ < size_ && (data_[position_] == '+' || data_[position_] == '-'))
                ++position_;
            if (position_ >= size_ || data_[position_] < '0' || data_[position_] > '9')
                return fail(error, QStringLiteral("invalid exponent"));
            while (position_ < size_ && data_[position_] >= '0' && data_[position_] <= '9')
                ++position_;
        }
        const std::string_view token(data_ + start, static_cast<size_t>(position_ - start));
        if (isInteger && token != "-0") {
            const bool negative = token[0] == '-';
            const std::string_view magnitude = negative ? token.substr(1) : token;
            quint64 magnitudeValue = 0;
            if (parseUInt64Token(magnitude, magnitudeValue)) {
                if (!negative) {
                    out.kind = JsonNode::Kind::UInt;
                    out.unsignedInt = magnitudeValue;
                    return true;
                }
                constexpr quint64 kInt64MinMagnitude = quint64(1) << 63;
                if (magnitudeValue <= kInt64MinMagnitude) {
                    out.kind = JsonNode::Kind::Int;
                    if (magnitudeValue == kInt64MinMagnitude)
                        out.signedInt = std::numeric_limits<qint64>::min();
                    else
                        out.signedInt = -static_cast<qint64>(magnitudeValue);
                    return true;
                }
            }
        }
        double value = 0.0;
        if (!parseDoubleToken(token, value))
            return fail(error, QStringLiteral("number is out of finite binary64 range"));
        out.kind = JsonNode::Kind::Double;
        out.number = value;
        return true;
    }

    const char *data_;
    int size_;
    int position_ = 0;
    int nodes_ = 0;
};

void appendEscapedString(QByteArray &out, const QString &string)
{
    const QByteArray utf8 = string.toUtf8();
    static const char hex[] = "0123456789abcdef";
    out += '"';
    for (char c : utf8) {
        const unsigned char u = static_cast<unsigned char>(c);
        switch (u) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (u < 0x20) {
                out += "\\u00";
                out += hex[(u >> 4) & 0xf];
                out += hex[u & 0xf];
            } else {
                out += static_cast<char>(u);
            }
        }
    }
    out += '"';
}

bool formatDouble(double value, QByteArray &out)
{
    if (value == 0.0) {
        out += std::signbit(value) ? "-0.0" : "0.0";
        return true;
    }
    char buffer[64];
    const auto result = std::to_chars(buffer, buffer + sizeof(buffer), value, std::chars_format::scientific);
    if (result.ec != std::errc())
        return false;
    std::string_view text(buffer, static_cast<size_t>(result.ptr - buffer));
    bool negative = false;
    if (!text.empty() && text.front() == '-') {
        negative = true;
        text.remove_prefix(1);
    }
    const size_t epos = text.find('e');
    if (epos == std::string_view::npos)
        return false;
    QByteArray digits;
    for (size_t i = 0; i < epos; ++i) {
        if (text[i] == '.')
            continue;
        if (text[i] < '0' || text[i] > '9')
            return false;
        digits += text[i];
    }
    int exponent = 0;
    std::string_view expText = text.substr(epos + 1);
    if (expText.empty())
        return false;
    bool negativeExponent = false;
    if (expText.front() == '+' || expText.front() == '-') {
        negativeExponent = expText.front() == '-';
        expText.remove_prefix(1);
    }
    const auto expResult = std::from_chars(expText.data(), expText.data() + expText.size(), exponent);
    if (expResult.ec != std::errc() || expResult.ptr != expText.data() + expText.size() || digits.isEmpty())
        return false;
    if (negativeExponent)
        exponent = -exponent;
    while (digits.size() > 1 && digits.endsWith('0'))
        digits.chop(1);
    if (negative)
        out += '-';
    if (exponent >= -5 && exponent <= 15) {
        if (exponent >= 0) {
            const int integerDigits = exponent + 1;
            if (digits.size() > integerDigits) {
                out += digits.left(integerDigits);
                out += '.';
                out += digits.mid(integerDigits);
            } else {
                out += digits;
                out += QByteArray(integerDigits - static_cast<int>(digits.size()), '0');
                out += ".0";
            }
        } else {
            out += "0.";
            out += QByteArray(-exponent - 1, '0');
            out += digits;
        }
    } else {
        out += digits.at(0);
        if (digits.size() > 1) {
            out += '.';
            out += digits.mid(1);
        }
        out += 'e';
        out += exponent >= 0 ? '+' : '-';
        out += QByteArray::number(exponent >= 0 ? exponent : -exponent);
    }
    return true;
}

bool serializeNode(const JsonNode &node, QByteArray &out, QString &error)
{
    switch (node.kind) {
    case JsonNode::Kind::Null:
        out += "null";
        return true;
    case JsonNode::Kind::Bool:
        out += node.boolean ? "true" : "false";
        return true;
    case JsonNode::Kind::Int:
        out += QByteArray::number(node.signedInt);
        return true;
    case JsonNode::Kind::UInt:
        out += QByteArray::number(node.unsignedInt);
        return true;
    case JsonNode::Kind::Double:
        if (!formatDouble(node.number, out)) {
            error = QStringLiteral("failed to canonicalize binary64 number");
            return false;
        }
        return true;
    case JsonNode::Kind::String:
        appendEscapedString(out, node.string);
        return true;
    case JsonNode::Kind::Array:
        out += '[';
        for (int i = 0; i < node.array.size(); ++i) {
            if (i)
                out += ',';
            if (!serializeNode(node.array.at(i), out, error))
                return false;
        }
        out += ']';
        return true;
    case JsonNode::Kind::Object: {
        QVector<QPair<QByteArray, const JsonNode *>> entries;
        entries.reserve(node.object.size());
        for (auto it = node.object.constBegin(); it != node.object.constEnd(); ++it)
            entries.append({it.key().toUtf8(), &it.value()});
        std::sort(entries.begin(), entries.end(), [](const auto &a, const auto &b) { return a.first < b.first; });
        out += '{';
        for (int i = 0; i < entries.size(); ++i) {
            if (i)
                out += ',';
            appendEscapedString(out, QString::fromUtf8(entries.at(i).first));
            out += ':';
            if (!serializeNode(*entries.at(i).second, out, error))
                return false;
        }
        out += '}';
        return true;
    }
    }
    error = QStringLiteral("unsupported JSON node");
    return false;
}

} // namespace

ExchangeCanonicalResult canonicalizeExchangeJson(const QByteArray &jsonBytes)
{
    ExchangeCanonicalResult result;
    JsonNode root;
    QString error;
    Parser parser(jsonBytes);
    if (!parser.parse(root, error)) {
        result.error = error;
        return result;
    }
    if (!serializeNode(root, result.bytes, error)) {
        result.bytes.clear();
        result.error = error;
        return result;
    }
    result.ok = true;
    return result;
}

} // namespace fs
