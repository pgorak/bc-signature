package example.com;

import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.signers.RSADigestSigner;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;

import java.io.FileOutputStream;
import java.io.InputStream;

import java.security.interfaces.RSAPrivateKey;
import java.util.ArrayList;
import java.util.List;

public class Main {
    public static void main(String[] args) {
        //standardSig();
        bouncyCastleSig();
    }

    private static void standardSig() {
        try {
            InputStream jksInputStream = Main.class.getResourceAsStream("/sskeystore.jks");
            KeyStore keyStore = KeyStore.getInstance("JKS");
            keyStore.load(jksInputStream, "jkspass".toCharArray());
            Certificate cert = keyStore.getCertificate("alias");
            Security.addProvider(new BouncyCastleProvider());
            PrivateKey privateKey = (PrivateKey) keyStore.getKey("alias", "jkspass".toCharArray());
            X509Certificate x509Certificate = (X509Certificate) cert;
            List certList = new ArrayList();
            certList.add(x509Certificate);
            InputStream hwInputStream = Main.class.getResourceAsStream("/hw.txt");

            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initSign(privateKey);
            signature.update(hwInputStream.readAllBytes());
            byte[] encryptedMessageHash = signature.sign();

            FileOutputStream fileOutputStream = new FileOutputStream("output.sig");
            fileOutputStream.write(encryptedMessageHash);
            fileOutputStream.close();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    private static void bouncyCastleSig() {
        try {
            InputStream inputStream = Main.class.getResourceAsStream("/sskeystore.jks");
            KeyStore keyStore = KeyStore.getInstance("JKS");
            keyStore.load(inputStream, "jkspass".toCharArray());
            PrivateKey privateKey = (PrivateKey) keyStore.getKey("alias", "jkspass".toCharArray());

            Digest digest = new SHA256Digest();
            RSADigestSigner rsaDigestSigner = new RSADigestSigner(digest);

            InputStream hwInputStream = Main.class.getResourceAsStream("/hw.txt");
            byte[] originalMsg = hwInputStream.readAllBytes();

            RSAPrivateKey rsaPrivateKey = (RSAPrivateKey) privateKey;
            CipherParameters cipherParameters = new RSAKeyParameters(true, rsaPrivateKey.getModulus(), rsaPrivateKey.getPrivateExponent());
            rsaDigestSigner.init(true, cipherParameters);
            rsaDigestSigner.update(originalMsg, 0, originalMsg.length);
            byte[] sigBytes = rsaDigestSigner.generateSignature();
            FileOutputStream fileOutputStream = new FileOutputStream("output.sig");
            fileOutputStream.write(sigBytes);
            fileOutputStream.close();
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}
