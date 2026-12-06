package com.ftw.connectivity.android

import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPOutputStream

/** In-memory plaintext only; encrypt the emitted gzip bytes before enqueueing. */
class MetadataBatcher(
    private val maxSamples: Int = 32,
    private val maxAgeMillis: Long = 30_000,
    private val maxPlaintextBytes: Int = 64 * 1024,
    private val clock: () -> Long = { android.os.SystemClock.elapsedRealtime() },
    private val enqueueEncryptedBatch: (compressed: ByteArray) -> Boolean
) {
    private val samples = mutableListOf<String>()
    private var firstAt = 0L
    init { require(maxSamples in 1..256 && maxAgeMillis > 0 && maxPlaintextBytes in 1024..1024 * 1024) }
    /** False applies producer backpressure; never silently lose health samples on a full queue. */
    @Synchronized fun add(sample: JSONObject): Boolean {
        val value = sample.toString()
        require(value.toByteArray().size <= maxPlaintextBytes / 2)
        if (samples.isNotEmpty() && (samples.size >= maxSamples || clock() - firstAt >= maxAgeMillis || samples.sumOf { it.toByteArray().size } + value.toByteArray().size + samples.size + 2 > maxPlaintextBytes)) {
            if (!flush()) return false
        }
        if (samples.isEmpty()) firstAt = clock()
        samples.add(value)
        return true
    }
    @Synchronized fun flushIfDue(): Boolean = if (samples.isNotEmpty() && clock() - firstAt >= maxAgeMillis) flush() else true
    @Synchronized fun flush(): Boolean {
        if (samples.isEmpty()) return true
        val array = JSONArray(); samples.forEach { array.put(JSONObject(it)) }
        val compressed = compressMetadata(array.toString().toByteArray())
        if (!enqueueEncryptedBatch(compressed)) return false
        samples.clear(); firstAt = 0; return true
    }
    companion object {
        fun compressMetadata(bytes: ByteArray): ByteArray { require(bytes.size <= 1024 * 1024); return ByteArrayOutputStream().use { out -> GZIPOutputStream(out).use { it.write(bytes) }; out.toByteArray() } }
    }
}
