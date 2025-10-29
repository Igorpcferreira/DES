/**
 * Classe principal de execução do DES
 *
 * Permite criptografar e descriptografar textos via linha de comando
 * nos modos ECB e CBC.
 */

import java.nio.charset.StandardCharsets;

public class Main {

    // Converte string hexadecimal para bytes
    private static byte[] hexParaBytes(String hex) {
        byte[] bytes = new byte[hex.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(hex.substring(2 * i, 2 * i + 2), 16);
        }
        return bytes;
    }

    // Converte bytes para string hexadecimal
    private static String bytesParaHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b));
        return sb.toString();
    }

    // Mostra instruções de uso
    private static void mostrarAjuda() {
        System.out.println("""
            === DES (FIPS-46) ===
            Modos: ECB e CBC
            Uso:
              java Main ecb enc <chaveHex> <mensagem>
              java Main ecb dec <chaveHex> <cifraHex>
              java Main cbc enc <chaveHex> <ivHex> <mensagem>
              java Main cbc dec <chaveHex> <ivHex> <cifraHex>
        """);
    }

    public static void main(String[] args) {
        try {
            if (args.length < 4) { mostrarAjuda(); return; }

            String modo = args[0].toLowerCase();
            String operacao = args[1].toLowerCase();
            byte[] chave = hexParaBytes(args[2]);

            if (modo.equals("ecb")) {
                if (operacao.equals("enc")) {
                    byte[] mensagem = args[3].getBytes(StandardCharsets.UTF_8);
                    byte[] criptografado = DES.encryptECB(mensagem, chave);
                    System.out.println("Texto cifrado (hex): " + bytesParaHex(criptografado));
                } else if (operacao.equals("dec")) {
                    byte[] cifra = hexParaBytes(args[3]);
                    byte[] decifrado = DES.decryptECB(cifra, chave);
                    System.out.println("Texto decifrado: " + new String(decifrado, StandardCharsets.UTF_8));
                }
            } else if (modo.equals("cbc")) {
                byte[] iv = hexParaBytes(args[3]);
                if (operacao.equals("enc")) {
                    byte[] mensagem = args[4].getBytes(StandardCharsets.UTF_8);
                    byte[] criptografado = DES.encryptCBC(mensagem, chave, iv);
                    System.out.println("Texto cifrado (hex): " + bytesParaHex(criptografado));
                } else if (operacao.equals("dec")) {
                    byte[] cifra = hexParaBytes(args[4]);
                    byte[] decifrado = DES.decryptCBC(cifra, chave, iv);
                    System.out.println("Texto decifrado: " + new String(decifrado, StandardCharsets.UTF_8));
                }
            } else {
                mostrarAjuda();
            }

        } catch (Exception e) {
            System.err.println("Erro: " + e.getMessage());
        }
    }
}
