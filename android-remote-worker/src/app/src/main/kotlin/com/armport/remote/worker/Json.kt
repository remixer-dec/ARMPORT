package com.armport.remote.worker

/** Small strict JSON implementation for the six fixed worker operations. */
sealed interface JValue {
    /** The only serializer: emits canonical JSON, which is always ASCII. */
    fun writeCanonical(out: Appendable)

    fun canonical(): String = StringBuilder().also { writeCanonical(it) }.toString()
}

data object JNull : JValue {
    override fun writeCanonical(out: Appendable) { out.append("null") }
}

data class JBool(val value: Boolean) : JValue {
    override fun writeCanonical(out: Appendable) { out.append(if (value) "true" else "false") }
}

data class JNumber(val value: Long) : JValue {
    override fun writeCanonical(out: Appendable) { out.append(value.toString()) }
}

data class JString(val value: String) : JValue {
    override fun writeCanonical(out: Appendable) = writeJsonString(value, out)
}

/** Response-only lowercase hex text, written from retained bytes without a
 * transient String. Equal on the wire to `JString(bytes.hex())`; never parsed.
 */
class JHexBytes(private val bytes: ByteArray) : JValue {
    override fun writeCanonical(out: Appendable) {
        out.append('"')
        for (byte in bytes) {
            val value = byte.toInt() and 0xff
            out.append(HEX_DIGITS[value ushr 4]).append(HEX_DIGITS[value and 15])
        }
        out.append('"')
    }
}

data class JArray(val values: List<JValue>) : JValue {
    override fun writeCanonical(out: Appendable) {
        out.append('[')
        values.forEachIndexed { index, value ->
            if (index > 0) out.append(',')
            value.writeCanonical(out)
        }
        out.append(']')
    }
}

data class JObject(val values: Map<String, JValue>) : JValue {
    override fun writeCanonical(out: Appendable) {
        out.append('{')
        var first = true
        for ((key, value) in values.toSortedMap(Comparator(::compareJsonKeys))) {
            if (!first) out.append(',')
            first = false
            writeJsonString(key, out)
            out.append(':')
            value.writeCanonical(out)
        }
        out.append('}')
    }

    operator fun get(key: String): JValue = values[key]
        ?: throw ProtocolFailure("PROTOCOL_UNKNOWN_OR_MISSING_FIELD", "missing object field")

    fun exactKeys(expected: Set<String>): JObject {
        if (values.keys != expected) {
            throw ProtocolFailure("PROTOCOL_UNKNOWN_OR_MISSING_FIELD", "object fields are not exact")
        }
        return this
    }

    fun string(key: String, maxLength: Int = 512): String {
        val value = (this[key] as? JString)?.value
        if (value == null || value.isEmpty() || value.length > maxLength) {
            throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "text field is invalid")
        }
        return value
    }

    fun nullableString(key: String): String? {
        return when (val value = this[key]) {
            JNull -> null
            is JString -> value.value
            else -> throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "nullable text field is invalid")
        }
    }

    fun bytes(key: String, maxBytes: Int): ByteArray = hexDecode(this[key].asString(), maxBytes)

    fun number(key: String, minimum: Long = 0): Long {
        val value = (this[key] as? JNumber)?.value
        if (value == null || value < minimum) {
            throw ProtocolFailure("PROTOCOL_COERCED_SCALAR", "integer field is invalid")
        }
        return value
    }

    fun bool(key: String): Boolean = (this[key] as? JBool)?.value
        ?: throw ProtocolFailure("PROTOCOL_COERCED_SCALAR", "boolean field is invalid")

    fun obj(key: String): JObject = this[key] as? JObject
        ?: throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "object field is invalid")

    fun array(key: String): JArray = this[key] as? JArray
        ?: throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "array field is invalid")
}

class ProtocolFailure(val reasonCode: String, val shortLabel: String) : Exception(shortLabel)

// Python's canonical encoder orders Unicode code points, not UTF-16 units.
private fun compareJsonKeys(left: String, right: String): Int {
    var a = 0
    var b = 0
    while (a < left.length && b < right.length) {
        val x = Character.codePointAt(left, a)
        val y = Character.codePointAt(right, b)
        if (x != y) return x.compareTo(y)
        a += Character.charCount(x)
        b += Character.charCount(y)
    }
    return (left.length - a).compareTo(right.length - b)
}

private fun writeJsonString(value: String, out: Appendable) {
    out.append('"')
    var plain = 0
    for (index in value.indices) {
        val character = value[index]
        val escaped = when (character) {
            '"' -> "\\\""
            '\\' -> "\\\\"
            '\b' -> "\\b"
            '\u000c' -> "\\f"
            '\n' -> "\\n"
            '\r' -> "\\r"
            '\t' -> "\\t"
            in '\u0000'..'\u001f' -> "\\u%04x".format(character.code)
            in '\u007f'..'\uffff' -> "\\u%04x".format(character.code)
            else -> continue
        }
        out.append(value, plain, index).append(escaped)
        plain = index + 1
    }
    out.append(value, plain, value.length).append('"')
}

/** Canonical length in bytes, without materializing the text. */
fun JValue.canonicalLength(): Long = CanonicalLength().also { writeCanonical(it) }.count

private class CanonicalLength : Appendable {
    var count = 0L
    override fun append(c: Char): Appendable { count += 1; return this }
    override fun append(csq: CharSequence?): Appendable { count += (csq ?: "null").length; return this }
    override fun append(csq: CharSequence?, start: Int, end: Int): Appendable { count += end - start; return this }
}

/** Streams canonical ASCII to [out] through a small buffer; call [flush] at the end. */
class CanonicalStreamWriter(private val out: java.io.OutputStream) : Appendable {
    private val buffer = ByteArray(16 * 1024)
    private var used = 0
    var count = 0L
        private set

    override fun append(c: Char): Appendable {
        check(c.code < 0x80) { "canonical JSON is ASCII" }
        if (used == buffer.size) drain()
        buffer[used++] = c.code.toByte()
        count += 1
        return this
    }

    override fun append(csq: CharSequence?): Appendable = (csq ?: "null").let { append(it, 0, it.length) }

    override fun append(csq: CharSequence?, start: Int, end: Int): Appendable {
        val text = csq ?: "null"
        for (index in start until end) append(text[index])
        return this
    }

    fun flush() = drain()

    private fun drain() {
        out.write(buffer, 0, used)
        used = 0
    }
}

/** Compares emitted canonical text against [expected] byte by byte. */
private class CanonicalMatcher(private val expected: ByteArray) : Appendable {
    private var offset = 0
    var matches = true
        private set
    val complete: Boolean get() = matches && offset == expected.size

    override fun append(c: Char): Appendable {
        if (matches && (offset >= expected.size || expected[offset++].toInt() != c.code)) matches = false
        return this
    }

    override fun append(csq: CharSequence?): Appendable = (csq ?: "null").let { append(it, 0, it.length) }

    override fun append(csq: CharSequence?, start: Int, end: Int): Appendable {
        val text = csq ?: "null"
        var index = start
        while (matches && index < end) append(text[index++])
        return this
    }
}

fun parseCanonicalJson(bytes: ByteArray, label: String, maxBytes: Int): JObject {
    if (bytes.size > maxBytes) {
        throw ProtocolFailure("TRANSPORT_REQUEST_OVERSIZE", "$label exceeds its byte limit")
    }
    if (bytes.any { it.toInt() < 0 }) {
        throw ProtocolFailure("PROTOCOL_MALFORMED_JSON", "$label is not ASCII JSON")
    }
    val text = bytes.toString(Charsets.US_ASCII)
    val value = JsonParser(text).parse()
    val objectValue = value as? JObject
        ?: throw ProtocolFailure("PROTOCOL_RECORD_INVALID", "$label must be an object")
    // Compare in place: re-serializing a large body would cost several more
    // body-sized arrays than the request admission reserves.
    if (!CanonicalMatcher(bytes).also { objectValue.writeCanonical(it) }.complete) {
        throw ProtocolFailure("PROTOCOL_NONCANONICAL", "$label is not canonical JSON")
    }
    return objectValue
}

private class JsonParser(private val input: String) {
    private var offset = 0
    private var depth = 0
    private var nodes = 0

    fun parse(): JValue {
        val value = parseValue()
        skipWhitespace()
        if (offset != input.length) fail()
        return value
    }

    private fun parseValue(): JValue {
        if (++depth > 64 || ++nodes > 100_000) {
            throw ProtocolFailure("RESOURCE_LIMIT", "JSON structure exceeds the worker limit")
        }
        try {
        skipWhitespace()
        if (offset >= input.length) fail()
        return when (input[offset]) {
            '{' -> parseObject()
            '[' -> parseArray()
            '"' -> JString(parseString())
            't' -> parseLiteral("true", JBool(true))
            'f' -> parseLiteral("false", JBool(false))
            'n' -> parseLiteral("null", JNull)
            '-', in '0'..'9' -> JNumber(parseNumber())
            else -> fail()
        }
        } finally {
            depth--
        }
    }

    private fun parseObject(): JObject {
        expect('{')
        skipWhitespace()
        val result = linkedMapOf<String, JValue>()
        if (peek('}')) {
            offset++
            return JObject(result)
        }
        while (true) {
            skipWhitespace()
            if (offset >= input.length || input[offset] != '"') fail()
            val key = parseString()
            if (result.containsKey(key)) {
                throw ProtocolFailure("PROTOCOL_DUPLICATE_FIELD", "object contains a duplicate field")
            }
            skipWhitespace(); expect(':')
            result[key] = parseValue()
            skipWhitespace()
            when {
                peek('}') -> { offset++; return JObject(result) }
                peek(',') -> offset++
                else -> fail()
            }
        }
    }

    private fun parseArray(): JArray {
        expect('[')
        skipWhitespace()
        val result = mutableListOf<JValue>()
        if (peek(']')) {
            offset++
            return JArray(result)
        }
        while (true) {
            result += parseValue()
            skipWhitespace()
            when {
                peek(']') -> { offset++; return JArray(result) }
                peek(',') -> offset++
                else -> fail()
            }
        }
    }

    private fun parseString(): String {
        expect('"')
        val result = StringBuilder()
        while (offset < input.length) {
            when (val character = input[offset++]) {
                '"' -> return result.toString()
                '\\' -> {
                    if (offset >= input.length) fail()
                    when (val escaped = input[offset++]) {
                        '"', '\\', '/' -> result.append(escaped)
                        'b' -> result.append('\b')
                        'f' -> result.append('\u000c')
                        'n' -> result.append('\n')
                        'r' -> result.append('\r')
                        't' -> result.append('\t')
                        'u' -> {
                            if (offset + 4 > input.length) fail()
                            val hex = input.substring(offset, offset + 4)
                            val code = hex.toIntOrNull(16) ?: fail()
                            offset += 4
                            result.append(code.toChar())
                        }
                        else -> fail()
                    }
                }
                in '\u0000'..'\u001f' -> fail()
                else -> result.append(character)
            }
        }
        fail()
    }

    private fun parseNumber(): Long {
        val start = offset
        if (peek('-')) offset++
        if (offset >= input.length || !input[offset].isDigit()) fail()
        if (input[offset] == '0') {
            offset++
            if (offset < input.length && input[offset].isDigit()) fail()
        } else {
            while (offset < input.length && input[offset].isDigit()) offset++
        }
        if (offset < input.length && input[offset] in ".eE") fail()
        return input.substring(start, offset).toLongOrNull() ?: fail()
    }

    private fun parseLiteral(literal: String, value: JValue): JValue {
        if (!input.startsWith(literal, offset)) fail()
        offset += literal.length
        return value
    }

    private fun skipWhitespace() {
        while (offset < input.length && input[offset] in " \t\r\n") offset++
    }

    private fun expect(value: Char) {
        if (offset >= input.length || input[offset++] != value) fail()
    }

    private fun peek(value: Char): Boolean = offset < input.length && input[offset] == value

    private fun fail(): Nothing = throw ProtocolFailure("PROTOCOL_MALFORMED_JSON", "JSON is malformed")
}

fun JValue.asString(): String = (this as? JString)?.value
    ?: throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "field is not text")

fun JValue.asObject(): JObject = this as? JObject
    ?: throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "field is not an object")

fun JValue.asArray(): JArray = this as? JArray
    ?: throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "field is not an array")

fun JValue.asNumber(): Long = (this as? JNumber)?.value
    ?: throw ProtocolFailure("PROTOCOL_COERCED_SCALAR", "field is not an integer")

fun JValue.asBool(): Boolean = (this as? JBool)?.value
    ?: throw ProtocolFailure("PROTOCOL_COERCED_SCALAR", "field is not boolean")

fun jObject(vararg values: Pair<String, JValue>): JObject = JObject(linkedMapOf(*values))

fun jArray(values: Iterable<JValue>): JArray = JArray(values.toList())

fun jString(value: String): JString = JString(value)

fun jNumber(value: Long): JNumber = JNumber(value)

fun jBool(value: Boolean): JBool = JBool(value)

fun hexDecode(value: String, maxBytes: Int = WorkerConfig.maxRequestBytes.toInt()): ByteArray {
    if (value.length.toLong() > maxBytes.toLong() * 2L) {
        throw ProtocolFailure("TRANSPORT_REQUEST_OVERSIZE", "binary field exceeds its byte limit")
    }
    if (value.length % 2 != 0 || value.any { it !in "0123456789abcdef" }) {
        throw ProtocolFailure("PROTOCOL_FIELD_INVALID", "hex field is malformed")
    }
    return ByteArray(value.length / 2) { index ->
        ((value[index * 2].digitToInt(16) shl 4) or value[index * 2 + 1].digitToInt(16)).toByte()
    }
}

private const val HEX_DIGITS = "0123456789abcdef"

fun ByteArray.hex(): String {
    val digits = HEX_DIGITS
    val output = CharArray(size * 2)
    forEachIndexed { index, byte ->
        val value = byte.toInt() and 0xff
        output[index * 2] = digits[value ushr 4]
        output[index * 2 + 1] = digits[value and 15]
    }
    return String(output)
}

fun sha256Hex(bytes: ByteArray): String = java.security.MessageDigest
    .getInstance("SHA-256").digest(bytes).hex()
