package org.bouncycastle.pqc.crypto.test;

import java.security.SecureRandom;

import junit.framework.TestCase;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.AsymmetricCipherKeyPairGenerator;
import org.bouncycastle.crypto.params.AsymmetricKeyParameter;
import org.bouncycastle.pqc.crypto.ExhaustedPrivateKeyException;
import org.bouncycastle.pqc.crypto.MessageSigner;
import org.bouncycastle.pqc.crypto.lms.HSSKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.lms.HSSKeyPairGenerator;
import org.bouncycastle.pqc.crypto.lms.HSSSigner;
import org.bouncycastle.pqc.crypto.lms.LMOtsParameters;
import org.bouncycastle.pqc.crypto.lms.LMSKeyGenerationParameters;
import org.bouncycastle.pqc.crypto.lms.LMSKeyPairGenerator;
import org.bouncycastle.pqc.crypto.lms.LMSParameters;
import org.bouncycastle.pqc.crypto.lms.LMSPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.lms.LMSSigner;
import org.bouncycastle.pqc.crypto.lms.LMSigParameters;
import org.bouncycastle.pqc.crypto.util.PrivateKeyFactory;
import org.bouncycastle.pqc.crypto.util.PrivateKeyInfoFactory;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.Strings;

public class LMSTest
    extends TestCase
{
    public void testKeyGenAndSign()
        throws Exception
    {
        byte[] msg = Strings.toByteArray("Hello, world!");
        AsymmetricCipherKeyPairGenerator kpGen = new LMSKeyPairGenerator();

        kpGen.init(new LMSKeyGenerationParameters(
            new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4), new SecureRandom()));

        AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();

        LMSSigner signer = new LMSSigner();

        signer.init(true, kp.getPrivate());

        byte[] sig = signer.generateSignature(msg);

        signer.init(false, kp.getPublic());

        assertTrue(signer.verifySignature(msg, sig));
    }

    public void testKeyGenAndSignTwoSigsWithShard()
        throws Exception
    {
        byte[] msg1 = Strings.toByteArray("Hello, world!");
        byte[] msg2 = Strings.toByteArray("Now is the time");

        AsymmetricCipherKeyPairGenerator kpGen = new LMSKeyPairGenerator();

        kpGen.init(new LMSKeyGenerationParameters(
            new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4), new SecureRandom()));

        AsymmetricCipherKeyPair kp = kpGen.generateKeyPair();

        LMSPrivateKeyParameters privKey = ((LMSPrivateKeyParameters)kp.getPrivate()).extractKeyShard(2);

        assertEquals(2, ((LMSPrivateKeyParameters)kp.getPrivate()).getIndex());

        LMSSigner signer = new LMSSigner();

        assertEquals(2, privKey.getUsagesRemaining());
        assertEquals(0, privKey.getIndex());

        signer.init(true, privKey);

        byte[] sig1 = signer.generateSignature(msg1);

        assertEquals(1, privKey.getIndex());

        signer.init(false, kp.getPublic());

        assertTrue(signer.verifySignature(msg1, sig1));

        signer.init(true, privKey);

        byte[] sig = signer.generateSignature(msg2);

        assertEquals(2, privKey.getIndex());

        signer.init(false, kp.getPublic());

        assertTrue(signer.verifySignature(msg2, sig));

        try
        {
            sig = signer.generateSignature(msg2);
            fail("no exception");
        }
        catch (ExhaustedPrivateKeyException e)
        {
            assertEquals("ots private key exhausted", e.getMessage());
        }

        signer.init(true, ((LMSPrivateKeyParameters)kp.getPrivate()));

        sig = signer.generateSignature(msg1);

        assertEquals(3, ((LMSPrivateKeyParameters)kp.getPrivate()).getIndex());

        assertFalse(Arrays.areEqual(sig1, sig));

        signer.init(false, kp.getPublic());

        assertTrue(signer.verifySignature(msg1, sig1));

        PrivateKeyInfo pInfo = PrivateKeyInfoFactory.createPrivateKeyInfo(kp.getPrivate());
        AsymmetricKeyParameter pKey = PrivateKeyFactory.createKey(pInfo.getEncoded());

        signer.init(false, ((LMSPrivateKeyParameters)pKey).getPublicKey());

        assertTrue(signer.verifySignature(msg1, sig1));
    }

    // a valid LMS/HSS signature with appended trailing bytes must not verify (signature malleability)
    public void test_shouldRejectTrailingBytesAndMalformedSignature()
        throws Exception
    {
        SecureRandom rnd = new SecureRandom();
        byte[] msg = Strings.toByteArray("the message that was signed");

        LMSKeyPairGenerator lmsKpg = new LMSKeyPairGenerator();
        lmsKpg.init(new LMSKeyGenerationParameters(
            new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4), rnd));
        AsymmetricCipherKeyPair lmsKp = lmsKpg.generateKeyPair();

        LMSSigner lmsSigner = new LMSSigner();
        lmsSigner.init(true, lmsKp.getPrivate());
        byte[] lmsSig = lmsSigner.generateSignature(msg);

        LMSSigner lmsVerifier = new LMSSigner();
        lmsVerifier.init(false, lmsKp.getPublic());
        assertTrue("pristine LMS signature should verify", lmsVerifier.verifySignature(msg, lmsSig));

        assertRejected("LMS signature with trailing bytes must be rejected (malleability)",
            lmsVerifier, msg, Arrays.copyOf(lmsSig, lmsSig.length + 16));
        assertRejected("LMS signature with a single trailing byte must be rejected",
            lmsVerifier, msg, Arrays.copyOf(lmsSig, lmsSig.length + 1));
        assertRejected("empty signature must be rejected", lmsVerifier, msg, new byte[0]);
        assertRejected("truncated signature must be rejected",
            lmsVerifier, msg, Arrays.copyOf(lmsSig, lmsSig.length / 2));
        assertRejected("all-zero signature must be rejected",
            lmsVerifier, msg, new byte[lmsSig.length]);

        HSSKeyPairGenerator hssKpg = new HSSKeyPairGenerator();
        hssKpg.init(new HSSKeyGenerationParameters(new LMSParameters[]{
            new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4),
            new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4)}, rnd));
        AsymmetricCipherKeyPair hssKp = hssKpg.generateKeyPair();

        HSSSigner hssSigner = new HSSSigner();
        hssSigner.init(true, hssKp.getPrivate());
        byte[] hssSig = hssSigner.generateSignature(msg);

        HSSSigner hssVerifier = new HSSSigner();
        hssVerifier.init(false, hssKp.getPublic());
        assertTrue("pristine HSS signature should verify", hssVerifier.verifySignature(msg, hssSig));
        assertRejected("HSS signature with trailing bytes must be rejected",
            hssVerifier, msg, Arrays.copyOf(hssSig, hssSig.length + 16));
    }

    private static void assertRejected(String label, MessageSigner verifier, byte[] msg, byte[] sig)
    {
        boolean accepted;
        try
        {
            accepted = verifier.verifySignature(msg, sig);
        }
        catch (RuntimeException e)
        {
            // LMSSigner and HSSSigner report a signature they cannot decode by throwing
            accepted = false;
        }
        assertFalse(label, accepted);
    }
}
