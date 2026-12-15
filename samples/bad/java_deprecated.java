
import java.security.MessageDigest;
import javax.crypto.Cipher;

public class Sample {
    void legacy(byte[] data) throws Exception {
        MessageDigest.getInstance("MD5");
        Cipher.getInstance("DES/ECB/PKCS5Padding");
    }
}
