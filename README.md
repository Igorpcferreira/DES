
# 🔐 Algoritmo DES (FIPS-46) em Java

Este projeto apresenta uma **implementação didática e comentada do algoritmo de criptografia simétrica DES (Data Encryption Standard)**, conforme o padrão **FIPS-46**.  
O código foi escrito com fins **educacionais** para demonstrar os princípios de funcionamento interno de um cifrador em blocos.

---

## 📘 Visão geral

O **DES** é um algoritmo de cifra de bloco com:
- **Tamanho do bloco:** 64 bits (8 bytes)
- **Tamanho da chave:** 64 bits (8 bytes, sendo 8 bits usados para paridade → 56 bits efetivos)
- **Número de rodadas:** 16
- **Modos de operação implementados:**
    - **ECB (Electronic Codebook)**
    - **CBC (Cipher Block Chaining)**
- **Padding:** PKCS#5 (compatível com PKCS#7 para blocos de 8 bytes)
- **Dependências externas:** Nenhuma (implementação 100% pura em Java)

---

## 🧩 Estrutura do projeto

```
src/
 ├─ DES.java    → Implementação completa do algoritmo DES
 │                - Permutações IP/FP
 │                - Expansão E
 │                - Substituições (S-Boxes)
 │                - Permutação P
 │                - Geração de subchaves (PC-1, PC-2 e rotações)
 │                - Modos ECB e CBC
 │                - Padding PKCS#5
 │
 └─ Main.java   → Interface de linha de comando (CLI)
                  Permite criptografar e descriptografar textos informando
                  chave, IV e mensagem diretamente no terminal.
```

---

## ⚙️ Como compilar e executar

No diretório raiz do projeto:

```bash
javac src/*.java
```

---

### 🔸 Modo ECB

**Criptografar:**

```bash
java -cp src Main ecb enc 133457799bbcdff1 "hello world"
```

**Descriptografar:**

```bash
java -cp src Main ecb dec 133457799bbcdff1 <CIPHER_HEX>
```

---

### 🔸 Modo CBC

**Criptografar:**

```bash
java -cp src Main cbc enc 133457799bbcdff1 0001020304050607 "criptografia aplicada"
```

**Descriptografar:**

```bash
java -cp src Main cbc dec 133457799bbcdff1 0001020304050607 <CIPHER_HEX>
```

---

## 🧪 Exemplo prático

Entrada:
```
Texto:  "criptografia aplicada"
Chave:  133457799bbcdff1
IV:     0001020304050607
Modo:   CBC
```

Saída (exemplo):
```
Texto cifrado (hex): 9C6A7D8A0FE1C228E1D3E1C28913C99B
```

Descriptografando:
```
Texto decifrado: criptografia aplicada
```

---

## 🧰 API (uso programático)

```java
byte[] key = hex("133457799bbcdff1");
byte[] iv  = hex("0001020304050607");

byte[] cifrado   = DES.encryptCBC("texto".getBytes(StandardCharsets.UTF_8), key, iv);
byte[] decifrado = DES.decryptCBC(cifrado, key, iv);

System.out.println(new String(decifrado));
```

---

## 🧾 Teste clássico de validação

O vetor de teste oficial do FIPS-46:

| Tipo | Valor (hex) |
|------|--------------|
| Chave | 133457799BBCDFF1 |
| Bloco | 0123456789ABCDEF |
| Resultado esperado (ECB) | 85E813540F0AB405 |

Você pode testar adaptando o código do `Main` para operar com blocos fixos.

---

## ⚠️ Nota sobre segurança

O DES **não é seguro para uso moderno**, pois possui **chave efetiva de apenas 56 bits** e pode ser quebrado por força bruta.  
Seu uso hoje é apenas **acadêmico ou legado**.  
Para aplicações reais, recomenda-se **AES (Advanced Encryption Standard)** em modos como **GCM**.

---

## 👨‍💻 Autor e contexto

Projeto desenvolvido por **Igor Ferreira**  
PUC Goiás — Curso de Ciência da Computação  
Disciplina: **Criptografia Aplicada**

Feito com ❤️ e ☕ para fins de aprendizado.
