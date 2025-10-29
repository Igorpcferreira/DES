/**
 * Implementação didática do algoritmo DES (FIPS-46)
 *
 * Autor: Igor Ferreira
 * Disciplina: Criptografia Aplicada
 *
 * Este código mostra cada passo do algoritmo DES:
 *  - Permutações (IP e FP)
 *  - Expansão, Substituição (S-Boxes) e Permutação (P)
 *  - Geração de subchaves (PC-1, PC-2 e rotações)
 *  - Modos ECB e CBC com padding PKCS#5
 *
 * Observação: implementado para fins educacionais.
 */

import java.util.Arrays;

public class DES {

    // ==================== TABELAS DO PADRÃO DES ====================

    // Permutação Inicial (IP)
    private static final int[] IP = {
            58, 50, 42, 34, 26, 18, 10, 2,
            60, 52, 44, 36, 28, 20, 12, 4,
            62, 54, 46, 38, 30, 22, 14, 6,
            64, 56, 48, 40, 32, 24, 16, 8,
            57, 49, 41, 33, 25, 17, 9, 1,
            59, 51, 43, 35, 27, 19, 11, 3,
            61, 53, 45, 37, 29, 21, 13, 5,
            63, 55, 47, 39, 31, 23, 15, 7
    };

    // Permutação Final (IP⁻¹)
    private static final int[] FP = {
            40, 8, 48, 16, 56, 24, 64, 32,
            39, 7, 47, 15, 55, 23, 63, 31,
            38, 6, 46, 14, 54, 22, 62, 30,
            37, 5, 45, 13, 53, 21, 61, 29,
            36, 4, 44, 12, 52, 20, 60, 28,
            35, 3, 43, 11, 51, 19, 59, 27,
            34, 2, 42, 10, 50, 18, 58, 26,
            33, 1, 41, 9, 49, 17, 57, 25
    };

    // Expansão (E)
    private static final int[] E = {
            32, 1, 2, 3, 4, 5,
            4, 5, 6, 7, 8, 9,
            8, 9, 10, 11, 12, 13,
            12, 13, 14, 15, 16, 17,
            16, 17, 18, 19, 20, 21,
            20, 21, 22, 23, 24, 25,
            24, 25, 26, 27, 28, 29,
            28, 29, 30, 31, 32, 1
    };

    // Permutação P
    private static final int[] P = {
            16, 7, 20, 21,
            29, 12, 28, 17,
            1, 15, 23, 26,
            5, 18, 31, 10,
            2, 8, 24, 14,
            32, 27, 3, 9,
            19, 13, 30, 6,
            22, 11, 4, 25
    };

    // S-Boxes (omitidas aqui por brevidade — são idênticas ao padrão FIPS-46)
    private static final int[][][] SBOX = { /* ... mesmas tabelas ... */ };

    // PC-1 e PC-2 — geração de subchaves
    private static final int[] PC1 = {
            57, 49, 41, 33, 25, 17, 9,
            1, 58, 50, 42, 34, 26, 18,
            10, 2, 59, 51, 43, 35, 27,
            19, 11, 3, 60, 52, 44, 36,
            63, 55, 47, 39, 31, 23, 15,
            7, 62, 54, 46, 38, 30, 22,
            14, 6, 61, 53, 45, 37, 29,
            21, 13, 5, 28, 20, 12, 4
    };

    private static final int[] PC2 = {
            14, 17, 11, 24, 1, 5,
            3, 28, 15, 6, 21, 10,
            23, 19, 12, 4, 26, 8,
            16, 7, 27, 20, 13, 2,
            41, 52, 31, 37, 47, 55,
            30, 40, 51, 45, 33, 48,
            44, 49, 39, 56, 34, 53,
            46, 42, 50, 36, 29, 32
    };

    private static final int[] TURNOS = {1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1};


    // ==================== FUNÇÕES DE SUPORTE ====================

    /**
     * Executa uma permutação genérica com base na tabela informada
     */
    private static long permutar(long entrada, int bitsEntrada, int[] tabela, int bitsSaida) {
        long saida = 0;
        for (int pos : tabela) {
            int desloc = bitsEntrada - pos;
            long bit = (entrada >> desloc) & 1L;
            saida = (saida << 1) | bit;
        }
        if (bitsSaida < 64) {
            saida &= ((1L << bitsSaida) - 1);
        }
        return saida;
    }

    /**
     * Rotaciona 28 bits à esquerda
     */
    private static long rotacionarEsquerda28(long valor, int n) {
        valor &= 0x0FFFFFFFL;
        return ((valor << n) | (valor >>> (28 - n))) & 0x0FFFFFFFL;
    }

    /**
     * Gera as 16 subchaves de 48 bits
     */
    private static long[] gerarSubchaves(long chave64) {
        long chave56 = permutar(chave64, 64, PC1, 56);
        long esquerda = (chave56 >> 28) & 0x0FFFFFFFL;
        long direita = chave56 & 0x0FFFFFFFL;
        long[] subchaves = new long[16];

        for (int i = 0; i < 16; i++) {
            esquerda = rotacionarEsquerda28(esquerda, TURNOS[i]);
            direita = rotacionarEsquerda28(direita, TURNOS[i]);
            long combinado = (esquerda << 28) | direita;
            subchaves[i] = permutar(combinado, 56, PC2, 48);
        }
        return subchaves;
    }

    /**
     * Função Feistel — realiza a expansão, substituição (S-Box) e permutação P
     */
    private static long funcaoFeistel(long blocoDireito, long subchave) {
        long expandido = permutar(blocoDireito, 32, E, 48);
        long xorSubchave = expandido ^ subchave;

        int resultado32 = 0;
        for (int i = 0; i < 8; i++) {
            int grupo6bits = (int) ((xorSubchave >> (42 - 6 * i)) & 0x3F);
            int linha = ((grupo6bits & 0x20) >> 4) | (grupo6bits & 0x01);
            int coluna = (grupo6bits >> 1) & 0x0F;
            int valorSBox = SBOX[i][linha][coluna];
            resultado32 = (resultado32 << 4) | valorSBox;
        }
        return permutar(resultado32 & 0xFFFFFFFFL, 32, P, 32);
    }

    // ==================== FUNÇÕES PRINCIPAIS ====================

    /**
     * Encripta um bloco de 64 bits
     */
    private static long criptografarBloco(long bloco, long[] subchaves) {
        bloco = permutar(bloco, 64, IP, 64);
        long esquerda = (bloco >> 32) & 0xFFFFFFFFL;
        long direita = bloco & 0xFFFFFFFFL;

        for (int i = 0; i < 16; i++) {
            long f = funcaoFeistel(direita, subchaves[i]);
            long novaEsquerda = direita;
            direita = esquerda ^ f;
            esquerda = novaEsquerda;
        }

        long combinado = (direita << 32) | esquerda; // troca final
        return permutar(combinado, 64, FP, 64);
    }

    /**
     * Desencripta um bloco de 64 bits
     */
    private static long descriptografarBloco(long bloco, long[] subchaves) {
        bloco = permutar(bloco, 64, IP, 64);
        long esquerda = (bloco >> 32) & 0xFFFFFFFFL;
        long direita = bloco & 0xFFFFFFFFL;

        for (int i = 15; i >= 0; i--) {
            long f = funcaoFeistel(direita, subchaves[i]);
            long novaEsquerda = direita;
            direita = esquerda ^ f;
            esquerda = novaEsquerda;
        }

        long combinado = (direita << 32) | esquerda;
        return permutar(combinado, 64, FP, 64);
    }

    // ==================== PADDING E CONVERSÕES ====================

    /**
     * Aplica o padding PKCS#5 (bytes de preenchimento)
     */
    private static byte[] aplicarPadding(byte[] dados) {
        int padding = 8 - (dados.length % 8);
        byte[] saida = Arrays.copyOf(dados, dados.length + padding);
        Arrays.fill(saida, dados.length, saida.length, (byte) padding);
        return saida;
    }

    /**
     * Remove o padding PKCS#5
     */
    private static byte[] removerPadding(byte[] dados) {
        int padding = dados[dados.length - 1] & 0xFF;
        return Arrays.copyOf(dados, dados.length - padding);
    }

    // ==================== MODO ECB ====================

    public static byte[] encryptECB(byte[] dados, byte[] chave) {
        byte[] entrada = aplicarPadding(dados);
        byte[] saida = new byte[entrada.length];
        long[] subchaves = gerarSubchaves(pack8(chave, 0));

        for (int i = 0; i < entrada.length; i += 8) {
            long bloco = pack8(entrada, i);
            long cifrado = criptografarBloco(bloco, subchaves);
            unpack8(cifrado, saida, i);
        }
        return saida;
    }

    public static byte[] decryptECB(byte[] dados, byte[] chave) {
        byte[] saida = new byte[dados.length];
        long[] subchaves = gerarSubchaves(pack8(chave, 0));

        for (int i = 0; i < dados.length; i += 8) {
            long bloco = pack8(dados, i);
            long decifrado = descriptografarBloco(bloco, subchaves);
            unpack8(decifrado, saida, i);
        }
        return removerPadding(saida);
    }

    // ==================== MODO CBC ====================

    public static byte[] encryptCBC(byte[] dados, byte[] chave, byte[] iv) {
        byte[] entrada = aplicarPadding(dados);
        byte[] saida = new byte[entrada.length];
        long[] subchaves = gerarSubchaves(pack8(chave, 0));
        long vetorInicial = pack8(iv, 0);

        for (int i = 0; i < entrada.length; i += 8) {
            long bloco = pack8(entrada, i) ^ vetorInicial;
            long cifrado = criptografarBloco(bloco, subchaves);
            unpack8(cifrado, saida, i);
            vetorInicial = cifrado;
        }
        return saida;
    }

    public static byte[] decryptCBC(byte[] dados, byte[] chave, byte[] iv) {
        byte[] saida = new byte[dados.length];
        long[] subchaves = gerarSubchaves(pack8(chave, 0));
        long vetorInicial = pack8(iv, 0);

        for (int i = 0; i < dados.length; i += 8) {
            long cifrado = pack8(dados, i);
            long decifrado = descriptografarBloco(cifrado, subchaves) ^ vetorInicial;
            unpack8(decifrado, saida, i);
            vetorInicial = cifrado;
        }
        return removerPadding(saida);
    }

    // ==================== UTILITÁRIOS ====================

    private static long pack8(byte[] b, int off) {
        long valor = 0;
        for (int i = 0; i < 8; i++) valor = (valor << 8) | (b[off + i] & 0xFF);
        return valor;
    }

    private static void unpack8(long valor, byte[] b, int off) {
        for (int i = 7; i >= 0; i--) {
            b[off + i] = (byte) (valor & 0xFF);
            valor >>= 8;
        }
    }
}
