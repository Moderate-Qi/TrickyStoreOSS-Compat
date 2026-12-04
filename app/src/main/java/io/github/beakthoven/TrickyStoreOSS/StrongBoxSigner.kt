package io.github.beakthoven.TrickyStoreOSS

import io.github.beakthoven.TrickyStoreOSS.logging.Logger
import java.security.cert.Certificate
import java.security.cert.CertificateExpiredException
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateKey
import java.util.Collections
import java.util.Date
import java.util.concurrent.ConcurrentHashMap
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import org.bouncycastle.asn1.x500.style.IETFUtils

enum class StrongBoxKeyBoxTier(val rank: Int) {
    UNSUPPORTED(0),
    EXPIRED_LEGACY_FACTORY(1),
    VALID_TEE(2),
    NATIVE_STRONGBOX(3),
}

enum class StrongBoxKeyBoxSource {
    PRIMARY,
    MANUAL_STRONGBOX,
}

data class StrongBoxKeyBoxProfile(
    val tier: StrongBoxKeyBoxTier,
    val validNow: Boolean,
    val chainIntact: Boolean,
    val hasRkp: Boolean,
    val hasStrongBoxMarker: Boolean,
    val reason: String,
) {
    val isQualifiedStrongBox: Boolean
        get() = tier == StrongBoxKeyBoxTier.NATIVE_STRONGBOX && validNow && chainIntact
}

data class KeyBoxSelection(
    val keybox: CertificateGen.KeyBox,
    val profile: StrongBoxKeyBoxProfile,
    val source: StrongBoxKeyBoxSource,
)

/**
 * Assesses X.509 keybox validity/continuity and resolves keys for TEE and StrongBox requests.
 *
 * Uses native StrongBox keyboxes (`keybox_strongbox.xml` or a matching entry in `keybox.xml`) when
 * valid and intact; otherwise falls back directly to the validated primary keybox without inserting
 * extra intermediate CAs, treating all callers uniformly.
 */
object StrongBoxSigner {
    private const val PROVISIONING_INFO_OID = "1.3.6.1.4.1.11129.2.1.30"
    private const val LEGACY_GOOGLE_FACTORY_ROOT_SERIAL = "f92009e853b6b045"

    @Volatile private var primaryPool: Map<String, List<CertificateGen.KeyBox>> = emptyMap()
    @Volatile private var strongBoxPool: Map<String, List<CertificateGen.KeyBox>> = emptyMap()
    @Volatile private var auditHook: ((Boolean) -> Unit)? = null
    private val loggedRoutes = ConcurrentHashMap.newKeySet<String>()

    fun registerAuditHook(hook: (force: Boolean) -> Unit) {
        auditHook = hook
    }

    fun notifyRequestAudit(force: Boolean = false) {
        runCatching { auditHook?.invoke(force) }
    }

    fun updatePrimaryPool(pool: Map<String, List<CertificateGen.KeyBox>>) {
        primaryPool = pool
        loggedRoutes.clear()
    }

    fun updateStrongBoxPool(pool: Map<String, List<CertificateGen.KeyBox>>) {
        strongBoxPool = pool
        loggedRoutes.clear()
    }

    fun inspectKeyBox(keybox: CertificateGen.KeyBox, now: Date = Date()): StrongBoxKeyBoxProfile {
        val certs = keybox.certificates
        if (certs.isEmpty() || certs.any { it !is X509Certificate }) {
            return StrongBoxKeyBoxProfile(
                tier = StrongBoxKeyBoxTier.UNSUPPORTED,
                validNow = false,
                chainIntact = false,
                hasRkp = false,
                hasStrongBoxMarker = false,
                reason = "empty or non-X509 keybox chain",
            )
        }
        val x509 = certs.map { it as X509Certificate }
        val parent = x509.first()
        val hasRkp = x509.any { it.getExtensionValue(PROVISIONING_INFO_OID) != null }
        val hasNativeMarker = x509.dropLast(1).any(::hasStrongBoxSubject)

        val priv = keybox.keyPair.private
        val supportedPriv = priv is ECPrivateKey || priv is RSAPrivateKey ||
            priv.algorithm.equals("EC", true) || priv.algorithm.equals("ECDSA", true) ||
            priv.algorithm.equals("RSA", true)
        if (!supportedPriv || !parent.publicKey.encoded.contentEquals(keybox.keyPair.public.encoded)) {
            return StrongBoxKeyBoxProfile(
                tier = StrongBoxKeyBoxTier.UNSUPPORTED,
                validNow = false,
                chainIntact = false,
                hasRkp = hasRkp,
                hasStrongBoxMarker = hasNativeMarker,
                reason = "private key mismatch or unsupported signing algorithm",
            )
        }
        if (!verifyContinuityAndSignatures(x509)) {
            return StrongBoxKeyBoxProfile(
                tier = StrongBoxKeyBoxTier.UNSUPPORTED,
                validNow = false,
                chainIntact = false,
                hasRkp = hasRkp,
                hasStrongBoxMarker = hasNativeMarker,
                reason = "broken issuer continuity or signature in keybox chain",
            )
        }
        if (parent.basicConstraints < 0 || parent.keyUsage?.getOrNull(5) == false) {
            return StrongBoxKeyBoxProfile(
                tier = StrongBoxKeyBoxTier.UNSUPPORTED,
                validNow = isStrictlyValidAt(x509, now),
                chainIntact = true,
                hasRkp = hasRkp,
                hasStrongBoxMarker = hasNativeMarker,
                reason = "signing certificate lacks CA BasicConstraints or keyCertSign",
            )
        }

        val validNow = isStrictlyValidAt(x509, now)
        if (!validNow) {
            val legacyFactoryExpired = !hasRkp && x509.size >= 2 &&
                isLegacyGoogleFactoryRoot(x509.last()) &&
                isOnlyExpiredAt(x509, now)
            return if (legacyFactoryExpired) {
                StrongBoxKeyBoxProfile(
                    tier = StrongBoxKeyBoxTier.EXPIRED_LEGACY_FACTORY,
                    validNow = false,
                    chainIntact = true,
                    hasRkp = false,
                    hasStrongBoxMarker = hasNativeMarker,
                    reason = "legacy Google factory root certificate expired",
                )
            } else {
                StrongBoxKeyBoxProfile(
                    tier = StrongBoxKeyBoxTier.UNSUPPORTED,
                    validNow = false,
                    chainIntact = true,
                    hasRkp = hasRkp,
                    hasStrongBoxMarker = hasNativeMarker,
                    reason = "certificate expired or not yet valid",
                )
            }
        }

        val intermediates = if (x509.size > 1) x509.dropLast(1) else emptyList()
        if (hasNativeMarker && checkPathConstraints(intermediates, initialBelow = 0)) {
            return StrongBoxKeyBoxProfile(
                tier = StrongBoxKeyBoxTier.NATIVE_STRONGBOX,
                validNow = true,
                chainIntact = true,
                hasRkp = hasRkp,
                hasStrongBoxMarker = true,
                reason = "native StrongBox keybox ready",
            )
        }

        return StrongBoxKeyBoxProfile(
            tier = StrongBoxKeyBoxTier.VALID_TEE,
            validNow = true,
            chainIntact = true,
            hasRkp = hasRkp,
            hasStrongBoxMarker = hasNativeMarker,
            reason = if (hasRkp) "valid RKP direct-signing keybox" else "valid CA direct-signing keybox",
        )
    }

    /** Selects the best primary keybox per algorithm, keeping non-StrongBox intact/valid entries first. */
    fun selectPrimaryByAlgo(
        entriesByAlgo: Map<String, List<CertificateGen.KeyBox>>,
        now: Date = Date(),
    ): Map<String, CertificateGen.KeyBox> {
        val selected = LinkedHashMap<String, CertificateGen.KeyBox>()
        for ((algo, boxes) in entriesByAlgo) {
            if (boxes.isEmpty()) continue
            val best = boxes.withIndex().minWith(
                compareByDescending<IndexedValue<CertificateGen.KeyBox>> {
                    val p = inspectKeyBox(it.value, now)
                    if (p.chainIntact && p.validNow) 1 else 0
                }.thenByDescending {
                    val p = inspectKeyBox(it.value, now)
                    if (!p.hasStrongBoxMarker) 1 else 0
                }.thenByDescending {
                    inspectKeyBox(it.value, now).tier.rank
                }.thenBy { it.index },
            ).value
            selected[algo] = best
        }
        return Collections.unmodifiableMap(selected)
    }

    /**
     * Resolves a keybox for the requested algorithm and security level without inserting intermediate CAs.
     *
     * Native StrongBox keyboxes (`keybox_strongbox.xml` first, then `keybox.xml`) are preferred for
     * `securityLevel == 2`; otherwise all requests use the validated primary keybox directly.
     */
    fun resolveKeybox(
        algorithmName: String?,
        securityLevel: Int,
        fallbackPrimary: Map<String, CertificateGen.KeyBox>,
        now: Date = Date(),
    ): KeyBoxSelection? {
        notifyRequestAudit()
        val effectivePrimary = if (primaryPool.isNotEmpty()) {
            primaryPool
        } else {
            fallbackPrimary.mapValues { listOf(it.value) }
        }

        if (securityLevel == 2) {
            val sbCandidates = ArrayList<Candidate>()
            collectNativeStrongBox(strongBoxPool, StrongBoxKeyBoxSource.MANUAL_STRONGBOX, algorithmName, now, sbCandidates)
            collectNativeStrongBox(effectivePrimary, StrongBoxKeyBoxSource.PRIMARY, algorithmName, now, sbCandidates)
            if (sbCandidates.isNotEmpty()) {
                val chosen = sbCandidates.minWith(
                    compareBy<Candidate> { it.source.ordinal }
                        .thenBy { if (it.exactAlgo) 0 else 1 }
                        .thenByDescending { if (it.profile.hasRkp) 1 else 0 }
                        .thenBy { it.order },
                )
                logRouteOnce(
                    "sb:${chosen.source}:${chosen.profile.hasRkp}",
                    "StrongBox routed to ${chosen.source} native StrongBox keybox (${chosen.profile.reason})",
                )
                return KeyBoxSelection(chosen.keybox, chosen.profile, chosen.source)
            }
        }

        val candidates = ArrayList<Candidate>()
        var order = 0
        for ((algo, boxes) in effectivePrimary) {
            val exact = algorithmName != null && algo.equals(algorithmName, ignoreCase = true)
            for (box in boxes) {
                val profile = inspectKeyBox(box, now)
                candidates += Candidate(box, profile, StrongBoxKeyBoxSource.PRIMARY, exact, order++)
            }
        }
        if (candidates.isEmpty()) return null

        val chosen = candidates.minWith(
            compareByDescending<Candidate> { if (it.profile.chainIntact && it.profile.validNow) 1 else 0 }
                .thenByDescending { if (it.profile.chainIntact) 1 else 0 }
                .thenByDescending { if (!it.profile.hasStrongBoxMarker) 1 else 0 }
                .thenByDescending { it.profile.tier.rank }
                .thenBy { if (it.exactAlgo) 0 else 1 }
                .thenByDescending { if (it.profile.hasRkp) 1 else 0 }
                .thenBy { it.order },
        )
        return KeyBoxSelection(chosen.keybox, chosen.profile, chosen.source)
    }

    fun describePool(pool: Map<String, List<CertificateGen.KeyBox>>, now: Date = Date()): String =
        pool.entries.joinToString("; ") { (algo, boxes) ->
            boxes.joinToString(",") { box ->
                val p = inspectKeyBox(box, now)
                "$algo:${p.tier}(rkp=${p.hasRkp},valid=${p.validNow})"
            }
        }.ifEmpty { "empty" }

    private fun collectNativeStrongBox(
        pool: Map<String, List<CertificateGen.KeyBox>>,
        source: StrongBoxKeyBoxSource,
        algorithmName: String?,
        now: Date,
        out: MutableList<Candidate>,
    ) {
        if (pool.isEmpty()) return
        var order = 0
        for ((algo, boxes) in pool) {
            val exact = algorithmName != null && algo.equals(algorithmName, ignoreCase = true)
            for (box in boxes) {
                val profile = inspectKeyBox(box, now)
                if (profile.isQualifiedStrongBox) {
                    out += Candidate(box, profile, source, exact, order++)
                }
            }
        }
    }

    private fun verifyContinuityAndSignatures(chain: List<X509Certificate>): Boolean =
        runCatching {
            chain.zipWithNext().forEach { (cert, issuer) ->
                if (cert.issuerX500Principal != issuer.subjectX500Principal) return false
                cert.verify(issuer.publicKey)
            }
            val last = chain.last()
            if (last.subjectX500Principal == last.issuerX500Principal) {
                last.verify(last.publicKey)
            }
            true
        }.getOrDefault(false)

    private fun isStrictlyValidAt(chain: List<X509Certificate>, now: Date): Boolean =
        chain.all { cert -> runCatching { cert.checkValidity(now) }.isSuccess }

    private fun isOnlyExpiredAt(chain: List<X509Certificate>, now: Date): Boolean =
        chain.all { cert ->
            val err = runCatching { cert.checkValidity(now) }.exceptionOrNull()
            err == null || err is CertificateExpiredException
        }

    private fun isLegacyGoogleFactoryRoot(cert: X509Certificate): Boolean =
        runCatching {
            val x500 = X500Name.getInstance(cert.subjectX500Principal.encoded)
            x500.getRDNs(BCStyle.SERIALNUMBER).any { rdn ->
                rdn.typesAndValues.any { attr ->
                    IETFUtils.valueToString(attr.value).equals(LEGACY_GOOGLE_FACTORY_ROOT_SERIAL, ignoreCase = true)
                }
            }
        }.getOrDefault(false)

    private fun checkPathConstraints(intermediates: List<X509Certificate>, initialBelow: Int): Boolean {
        var nonSelfIssuedBelow = initialBelow
        for (cert in intermediates) {
            val pathLength = cert.basicConstraints
            if (pathLength < 0 || nonSelfIssuedBelow > pathLength) return false
            if (cert.keyUsage?.getOrNull(5) == false) return false
            if (cert.subjectX500Principal != cert.issuerX500Principal) {
                nonSelfIssuedBelow++
            }
        }
        return true
    }

    private fun hasStrongBoxSubject(cert: Certificate): Boolean {
        val x509 = cert as? X509Certificate ?: return false
        if (x509.subjectX500Principal.name.contains("StrongBox", ignoreCase = true)) return true
        return runCatching {
            X500Name.getInstance(x509.subjectX500Principal.encoded)
                .toString()
                .contains("StrongBox", ignoreCase = true)
        }.getOrDefault(false)
    }

    private fun logRouteOnce(key: String, message: String) {
        if (loggedRoutes.add(key)) {
            Logger.i(message)
        }
    }

    private data class Candidate(
        val keybox: CertificateGen.KeyBox,
        val profile: StrongBoxKeyBoxProfile,
        val source: StrongBoxKeyBoxSource,
        val exactAlgo: Boolean,
        val order: Int,
    )
}
