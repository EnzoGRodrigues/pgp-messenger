# 🔐 PGP Messenger — Simulador de Mensagens Seguras

Implementação de um caso de uso completo de proteção PGP em um aplicativo de troca de mensagens, desenvolvida como trabalho da disciplina de **Redes de Computadores** (Kurose & Ross, Cap. 8).

---

## 📋 Descrição

O projeto simula o esquema de segurança descrito no Kurose (slide 30, seção 8.5), combinando:

| Propriedade           | Mecanismo                                |
| --------------------- | ---------------------------------------- |
| **Confidencialidade** | AES-256-CBC (chave de sessão) + RSA-OAEP |
| **Autenticidade**     | Assinatura digital RSA-PSS               |
| **Integridade**       | SHA-256 + verificação de assinatura      |
| **Não-repúdio**       | Chave privada exclusiva do remetente     |

### Fluxo do Remetente (Alice)

```
mensagem
   │
   ├─→ SHA-256 → assinar com K⁻_Alice → assinatura
   │
   ├─→ {mensagem + assinatura} → AES-256-CBC(K_S) → payload cifrado
   │
   └─→ K_S → RSA-OAEP(K⁺_Bob) → chave de sessão cifrada

Pacote enviado: { payload_cifrado | chave_sessao_cifrada | IV }
```

### Fluxo do Destinatário (Bob)

```
Pacote recebido
   │
   ├─→ chave_sessao_cifrada → RSA-OAEP(K⁻_Bob) → K_S
   │
   ├─→ payload_cifrado + IV + K_S → AES-CBC decrypt → {mensagem + assinatura}
   │
   └─→ assinatura + mensagem → verificar com K⁺_Alice → ✅ / ❌
```

---

## 🗂️ Estrutura do Repositório

```
pgp-messenger/
├── pgp_messenger.py        # Implementação principal
├── tests/
│   └── test_pgp_messenger.py  # Testes automatizados (pytest)
├── requirements.txt
└── README.md
```

---

## 👥 Divisão de Tarefas

### Enzo — RSA: Geração de Chaves e Cifragem Assimétrica

**Funções:** `gerar_par_chaves`, `cifrar_chave_sessao`, `decifrar_chave_sessao`, `serializar_chave_publica`, `carregar_chave_publica`

Responsável pela geração do par de chaves RSA-2048 e pela cifragem/decifragem da chave de sessão usando RSA-OAEP com SHA-256. Também implementou os testes da classe `TestRSA`.

### Wesley — SHA-256, Assinatura Digital e Verificação

**Funções:** `calcular_hash`, `assinar_mensagem`, `verificar_assinatura`

Responsável pelo cálculo do hash SHA-256, geração da assinatura digital com RSA-PSS e verificação. Também implementou os testes da classe `TestHashEAssinatura`.

### Vitor — AES-CBC, Integração do Fluxo Completo e Testes

**Funções:** `cifrar_aes_cbc`, `decifrar_aes_cbc`, `enviar_mensagem_pgp`, `receber_mensagem_pgp`

Responsável pela cifração simétrica AES-256-CBC, montagem e desmontagem do pacote PGP completo, e pelos testes de integração da classe `TestAESEFluxoCompleto`.

---

## ⚙️ Requisitos

- Python 3.10+
- Biblioteca `cryptography` >= 41.0

```bash
pip install -r requirements.txt
```

**requirements.txt:**

```
cryptography>=41.0.0
pytest>=7.0.0
```

---

## ▶️ Como Executar

### Demonstração completa

```bash
python pgp_messenger.py
```

Saída esperada:

```
============================================================
  SIMULADOR DE MENSAGENS SEGURAS — ESQUEMA PGP
============================================================

[SETUP] Gerando pares de chaves RSA 2048 bits...
[SETUP] Chaves de Alice e Bob geradas com sucesso.

[ALICE] Mensagem original:
  "Olá Bob! Esta mensagem está protegida com criptografia PGP..."

[REMETENTE] Mensagem assinada e cifrada com sucesso.
[CANAL] Pacote transmitido (trecho do payload cifrado): ...
[DESTINATARIO] Assinatura VÁLIDA. Mensagem autêntica e íntegra.
[BOB] Mensagem recebida: "Olá Bob!..."
[OK] Mensagem decifrada coincide com o original. Teste passou!

============================================================
  TESTE DE ADULTERAÇÃO (ataque de Trudy)
============================================================
[TRUDY] Pacote adulterado enviado para Bob...
[DESTINATARIO] ALERTA: Assinatura INVÁLIDA! Mensagem pode ter sido adulterada.
[OK] Adulteração detectada corretamente. Integridade protegida!
```

### Testes automatizados

```bash
pytest tests/ -v
```
