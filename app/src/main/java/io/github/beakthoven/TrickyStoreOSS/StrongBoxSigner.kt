package io.github.beakthoven.TrickyStoreOSS

import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.Certificate
import java.security.cert.X509Certificate
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.RSAPrivateKey
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.ConcurrentHashMap
import javax.security.auth.x500.X500Principal
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder

/**
 * Issues a delegated intermediate CA containing a StrongBox subject marker for StrongBox-backed chains.
 *
 * Keeps the original keybox root trust anchor intact and supports CA parents with `pathLen=0` or
 * RKP provisioning extensions while leaving TEE chains untouched.
 */
object StrongBoxSigner {
    private data class CacheKey(val parentCertHash: String, val publicKeyHash: String)

    private val cache = ConcurrentHashMap<CacheKey, Triple<KeyPair, X500Name, List<Certificate>>>()
    private val random = SecureRandom()

    fun signingKey(keybox: CertificateGen.KeyBox): Triple<KeyPair, X500Name, List<Certificate>>? =
        runCatching { getOrCreateSigningKey(keybox) }.getOrNull()

    private fun getOrCreateSigningKey(keybox: CertificateGen.KeyBox): Triple<KeyPair, X500Name, List<Certificate>>? {
        val chain = keybox.certificates
        val parent = chain.firstOrNull() as? X509Certificate ?: return null
        if (chain.dropLast(1).any(::hasStrongBoxSubject)) {
            return Triple(keybox.keyPair, X500Name.getInstance(parent.subjectX500Principal.encoded), chain)
        }
        // Require a valid CA keypair (including pathLen=0 and RKP-provisioned CA parents)
        // whose keyUsage does not explicitly forbid keyCertSign.
        if (parent.basicConstraints < 0 ||
            parent.keyUsage?.getOrNull(5) == false ||
            !parent.publicKey.encoded.contentEquals(keybox.keyPair.public.encoded)
        ) {
            return null
        }
        val key = CacheKey(sha256Hex(parent.encoded), sha256Hex(keybox.keyPair.public.encoded))
        cache[key]?.let { return it }

        val created = createSigningKey(keybox, parent, chain) ?: return null
        if (cache.size >= MAX_CACHE_ENTRIES) cache.clear()
        return cache.putIfAbsent(key, created) ?: created
    }

    private fun createSigningKey(
        keybox: CertificateGen.KeyBox,
        parent: X509Certificate,
        chain: List<Certificate>,
    ): Triple<KeyPair, X500Name, List<Certificate>>? {
        val priv = keybox.keyPair.private
        val signerAlgorithm = when {
            priv is ECPrivateKey || priv.algorithm.equals("EC", true) || priv.algorithm.equals("ECDSA", true) ->
                "SHA256withECDSA"
            priv is RSAPrivateKey || priv.algorithm.equals("RSA", true) ->
                "SHA256withRSA"
            else -> return null
        }
        val key = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        val subject = X500Principal("CN=Android Keystore StrongBox, O=StrongBox")
        val serial = BigInteger(159, random).setBit(158)
        val builder = JcaX509v3CertificateBuilder(
            parent.subjectX500Principal,
            serial,
            parent.notBefore,
            parent.notAfter,
            subject,
            key.public,
        )
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(0))
        builder.addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.keyCertSign or KeyUsage.cRLSign))
        val extUtils = JcaX509ExtensionUtils()
        builder.addExtension(Extension.subjectKeyIdentifier, false, extUtils.createSubjectKeyIdentifier(key.public))
        val aki = runCatching { extUtils.createAuthorityKeyIdentifier(parent) }
            .getOrElse { extUtils.createAuthorityKeyIdentifier(parent.publicKey) }
        builder.addExtension(Extension.authorityKeyIdentifier, false, aki)
        val certificate = JcaX509CertificateConverter().getCertificate(
            builder.build(JcaContentSignerBuilder(signerAlgorithm).build(priv)),
        )
        certificate.verify(parent.publicKey)
        return Triple(key, X500Name.getInstance(subject.encoded), listOf(certificate) + chain)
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

    private fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(data)
            .joinToString("") { "%02x".format(it) }

    private const val MAX_CACHE_ENTRIES = 16
}
