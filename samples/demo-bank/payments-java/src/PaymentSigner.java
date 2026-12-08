package com.demobank.payments;

import java.security.*;
import javax.crypto.*;

public class PaymentSigner {
    public KeyPair newKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        return kpg.generateKeyPair();
    }
    public byte[] sign(PrivateKey key, byte[] data) throws Exception {
        Signature s = Signature.getInstance("SHA1withRSA");
        s.initSign(key);
        s.update(data);
        return s.sign();
    }
    public byte[] legacyEncrypt(SecretKey k, byte[] d) throws Exception {
        Cipher c = Cipher.getInstance("DESede/ECB/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, k);
        return c.doFinal(d);
    }
    public byte[] cardHash(byte[] pan) throws Exception {
        return MessageDigest.getInstance("MD5").digest(pan);
    }
    public byte[] modern(SecretKey k, byte[] d) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        return c.doFinal(d);
    }
    public KeyAgreement agree() throws Exception {
        return KeyAgreement.getInstance("ECDH");
    }
}
