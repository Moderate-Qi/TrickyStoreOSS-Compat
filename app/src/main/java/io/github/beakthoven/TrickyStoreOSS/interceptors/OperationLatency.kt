/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 * Per-operation distribution adapted from TEESimulator 72a0e25.
 * Match the additional post-operation wait in the supplied TEE80 router.
 */
package io.github.beakthoven.TrickyStoreOSS.interceptors

import java.security.SecureRandom
import java.util.concurrent.locks.LockSupport
import kotlin.math.exp

internal object OperationLatency {
    private val random = SecureRandom()
    @Volatile private var calibrationValue = 1.0
    private val scale: Double by lazy { calibrate() }

    enum class Kind(
        val medianMs: Double,
        val minMs: Double = 0.05,
        val maxMs: Double = 2_000.0,
        val sigma: Double = 0.30,
        val tailChance: Double = 0.04,
    ) {
        KEY_GEN_EC(18.0),
        KEY_GEN_EC_PLAIN(10.0, 8.0, maxMs = 13.0, sigma = 0.10, tailChance = 0.0),
        KEY_GEN_EC_ATTESTED(40.0, 32.0, maxMs = 54.0, sigma = 0.10, tailChance = 0.0),
        KEY_GEN_EC_STRONGBOX(48.0, 24.0, maxMs = 75.0, sigma = 0.10, tailChance = 0.0),
        KEY_GEN_EC_STRONGBOX_PLAIN(12.0, 9.0, maxMs = 15.0, sigma = 0.10, tailChance = 0.0),
        KEY_GEN_RSA(150.0),
        KEY_GEN_RSA_PLAIN(70.0, 40.0, maxMs = 95.0, sigma = 0.12, tailChance = 0.0),
        KEY_GEN_RSA_ATTESTED(160.0, 125.0, maxMs = 230.0, sigma = 0.12, tailChance = 0.0),
        IMPORT(20.0),
        IMPORT_STRONGBOX(35.0, 22.0),
        BEGIN(1.5, sigma = 0.12, tailChance = 0.0),
        UPDATE(0.5, sigma = 0.15, tailChance = 0.0),
        FINISH(4.0, sigma = 0.15, tailChance = 0.0),
        FINISH_STRONGBOX(7.0, 3.2, sigma = 0.15, tailChance = 0.0),
    }

    private fun calibrate(): Double {
        // TEE80 uses the time per volatile dependent multiply-add, relative to
        // 0.40 ns, bounded to [0.6, 2.2]. Run lazily on first software operation.
        val count = 300_000
        val started = System.nanoTime()
        repeat(count) { calibrationValue = calibrationValue * 1.0000001 + 1e-9 }
        val nsPerIteration = (System.nanoTime() - started).toDouble() / count
        return (nsPerIteration / 0.40).coerceIn(0.6, 2.2)
    }

    fun after(kind: Kind) {
        val cpuScale = scale
        val rawSpread = exp(random.nextGaussian() * kind.sigma)
        val spread = if (kind.tailChance <= 0.0) rawSpread.coerceIn(0.75, 1.35) else rawSpread
        val tail = if (kind.tailChance > 0.0 && random.nextDouble() < kind.tailChance) 2.5 else 1.0
        val waitNs = (kind.medianMs * cpuScale * spread * tail * 1_000_000)
            .coerceIn(kind.minMs * 1_000_000.0, kind.maxMs * 1_000_000.0).toLong()
        // This is additional time after successful work, not a total-time floor.
        LockSupport.parkNanos(waitNs)
    }
}
