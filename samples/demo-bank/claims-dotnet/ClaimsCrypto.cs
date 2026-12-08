using System.Security.Cryptography;
using System.Security.Authentication;

public class ClaimsCrypto {
    public byte[] Encrypt(byte[] data) {
        using var rsa = RSA.Create(2048);
        return rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
    }
    public byte[] Fingerprint(byte[] doc) {
        using var md5 = MD5.Create();
        return md5.ComputeHash(doc);
    }
    public ECDsa Signer() => ECDsa.Create();
    public SslProtocols Allowed = SslProtocols.Tls | SslProtocols.Tls12;
    public Aes Aes128() { var a = Aes.Create(); a.KeySize = 128; return a; }
}
