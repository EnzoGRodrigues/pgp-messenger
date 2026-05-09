## Resumo Individual + Proposta de Caso de Uso PGP em Aplicativo de Mensagens

**Grupo:** Enzo · Wesley · Vitor
**Data:** Maio de 2026
**Repositório GitHub:** https://github.com/EnzoGRodrigues/pgp-messenger

---

## 1. Resumo do Capítulo 8 — Seções 8.1 a 8.5

### 8.1 — O que é segurança de rede?

A segurança de redes envolve garantir quatro propriedades fundamentais na comunicação entre partes:

- **Confidencialidade:** somente o remetente e o destinatário legítimos podem compreender o conteúdo da mensagem transmitida. Para isso, a mensagem é cifrada pelo remetente e decifrada pelo destinatário.
- **Integridade de mensagem:** remetente e destinatário precisam ter a garantia de que a mensagem não foi alterada em trânsito, seja por acidentes ou por ação maliciosa.
- **Autenticação do ponto final:** ambas as partes devem ser capazes de confirmar a identidade uma da outra durante a comunicação.
- **Segurança operacional:** organizações conectadas à Internet devem proteger sua infraestrutura interna contra ataques externos por meio de firewalls, sistemas de detecção de intrusão e outros mecanismos.

O modelo clássico apresentado pelo livro utiliza três entidades: Alice (remetente), Bob (destinatário) e Trudy (intruso), que representa qualquer atacante capaz de interceptar, modificar ou injetar mensagens no canal de comunicação.

### 8.2 — Princípios de Criptografia

A criptografia permite que o remetente disfarce os dados de modo que um intruso não consiga extrair informação útil dos dados interceptados. A mensagem original é chamada de **texto aberto** (ou texto claro). Após ser processada por um algoritmo de criptografia com uma chave, torna-se um **texto cifrado**.

São identificados três cenários de ataque, classificados pela informação disponível ao atacante:

- **Ataque exclusivo a texto cifrado:** Trudy só tem acesso ao texto cifrado e tenta quebrar o código sem nenhuma referência ao original.
- **Ataque com texto aberto conhecido:** Trudy conhece pares (texto aberto, texto cifrado) e usa isso para inferir a chave.
- **Ataque com texto aberto escolhido:** Trudy pode escolher textos abertos e obter seus textos cifrados correspondentes, tornando a análise mais poderosa.

### 8.3 — Criptografia de Chaves Simétricas

Na criptografia simétrica, remetente e destinatário compartilham a mesma chave secreta. O livro apresenta exemplos históricos como a **cifra de César** (deslocamento fixo do alfabeto) e a **cifra monoalfabética** (substituição aleatória de letras). Essas cifras são vulneráveis a análise de frequência.

A abordagem moderna usa **cifras de bloco**, que dividem a mensagem em blocos de tamanho fixo (tipicamente 64 bits) e aplicam múltiplas rodadas de substituição e permutação. O padrão amplamente utilizado é o **AES (Advanced Encryption Standard)**.

Para evitar que blocos iguais no texto aberto produzam blocos iguais no texto cifrado, usa-se o **CBC (Cipher Block Chaining — Encadeamento do Bloco de Cifra)**. A ideia central é que cada bloco cifrado é combinado com o próximo bloco antes da cifragem, usando um **Vetor de Inicialização (IV)** para o primeiro bloco. O IV deve ser transmitido do emissor ao receptor como parte do protocolo.

### 8.4 — Criptografia de Chave Pública

Para contornar o problema da distribuição de chaves simétricas (como Alice e Bob compartilham a chave secreta sem que Trudy intercepte?), a criptografia de chave pública utiliza um **par de chaves**: uma **chave pública** (K⁺), conhecida por todos, e uma **chave privada** (K⁻), conhecida apenas pelo dono.

Uma mensagem cifrada com K⁺ só pode ser decifrada com K⁻, e vice-versa. O principal algoritmo é o **RSA**, cuja segurança baseia-se na dificuldade computacional de fatorar números inteiros muito grandes em seus fatores primos. O RSA opera com aritmética modular e possui dois componentes: a escolha do par de chaves e o algoritmo de cifragem/decifragem.

### 8.5 — Integridade de Mensagem, Assinaturas Digitais e Autenticação

#### Funções de Hash Criptográficas

Uma **função de hash** mapeia uma mensagem de tamanho arbitrário para um resumo (digest) de tamanho fixo. A propriedade essencial é a **resistência a colisões**: é computacionalmente inviável encontrar duas mensagens diferentes x e y tais que H(x) = H(y). Os algoritmos mais usados são MD5 (128 bits, considerado fraco) e SHA-256/SHA-512 (família SHA-2, amplamente seguros).

#### Código de Autenticação de Mensagem (MAC)

Para verificar integridade com chave compartilhada, remetente e destinatário usam um segredo s (chave de autenticação). O remetente envia a mensagem m junto com o hash H(m + s). O destinatário recalcula o hash e compara. Se baterem, a mensagem não foi alterada.

#### Assinaturas Digitais

A **assinatura digital** é o mecanismo que fornece autenticação, integridade e não-repúdio no mundo digital. O processo é:

1. O remetente (Bob) calcula o hash da mensagem: H(m).
2. Bob cifra H(m) com sua chave privada K⁻_B, gerando a assinatura K⁻_B(H(m)).
3. O pacote enviado contém a mensagem m + a assinatura.
4. O destinatário (Alice) decifra a assinatura usando a chave pública de Bob K⁺_B, obtendo H(m).
5. Alice independentemente calcula H(m) a partir de m e compara com o valor decifrado. Se coincidirem, a mensagem é autêntica e íntegra.

#### Certificação de Chaves Públicas e Autoridade Certificadora (CA)

O problema central da criptografia de chave pública é: como Alice sabe que a chave pública que ela recebeu realmente pertence a Bob, e não a Trudy se passando por Bob? A solução é a **Autoridade Certificadora (CA)**, uma entidade confiável que valida identidades e emite **certificados digitais** vinculando uma chave pública à identidade verificada de uma entidade.

#### Protocolos de Autenticação (ap1.0 a ap4.0)

O Kurose apresenta uma evolução de protocolos de autenticação, mostrando as vulnerabilidades de cada versão:

- **ap1.0:** Alice diz "Eu sou Alice" — Trudy pode fazer o mesmo.
- **ap2.0:** Alice envia seu endereço IP — Trudy pode falsificar (IP spoofing).
- **ap3.0:** Alice envia senha — Trudy pode gravar e reproduzir (ataque de repetição).
- **ap4.0:** Bob envia um número aleatório R (nonce), Alice responde com K\_{A-B}(R) — quebra o ataque de repetição, pois cada sessão tem um desafio único.

---

## 2. Proposta de Caso de Uso: Proteção PGP em Aplicativo de Mensagens

### 2.1 Contexto

O PGP (Pretty Good Privacy) é um esquema criptográfico que combina cifração simétrica, assimétrica e assinatura digital para prover **confidencialidade + autenticidade + integridade** em um único fluxo. O Kurose o descreve como o padrão de fato para e-mail seguro (seção 8.5.2), utilizando exatamente o projeto descrito no slide 30: hash → assinatura com chave privada → cifração com chave de sessão AES → cifração da chave de sessão com RSA.

### 2.2 Proposta de Aplicação

Propomos um **simulador de troca de mensagens seguras** baseado em PGP implementado em Python. O sistema modela dois usuários (Alice e Bob) que trocam mensagens com proteção completa.

**Fluxo do remetente (Alice):**

1. Gera um par de chaves RSA (2048 bits) — chave privada K⁻_A e pública K⁺_A.
2. Gera uma chave de sessão AES-256 aleatória (K_S) para cifrar a mensagem.
3. Calcula o hash SHA-256 da mensagem original.
4. Assina o hash com K⁻_A (assinatura digital).
5. Cifra o pacote {mensagem + assinatura} com AES-256 em modo CBC usando K_S.
6. Cifra K_S com a chave públic[Nome 3]a do destinatário K⁺_B (RSA-OAEP).
7. Envia: {mensagem cifrada AES + K_S cifrada RSA + assinatura}.

**Fluxo do destinatário (Bob):**

1. Decifra K_S usando sua chave privada K⁻_B.
2. Decifra o pacote AES usando K_S, obtendo {mensagem + assinatura}.
3. Decifra a assinatura usando K⁺_A, obtendo o hash original.
4. Calcula o hash SHA-256 da mensagem recebida.
5. Compara os dois hashes — se iguais, a mensagem é autêntica e íntegra.

**Biblioteca utilizada:** `cryptography` (Python) — fornece RSA (PKCS#1 / OAEP), AES-CBC e SHA-256.

### 2.3 Divisão de Tarefas no Grupo

| Membro | Responsabilidade                                                                       |
| ------ | -------------------------------------------------------------------------------------- |
| Enzo   | Geração de chaves RSA, cifragem/decifragem assimétrica, certificação pública           |
| Wesley | Funções de hash SHA-256, assinatura digital, verificação de assinatura                 |
| Vitor  | Cifração AES-CBC (chave de sessão), integração do fluxo completo, testes automatizados |

### 2.4 Tecnologias

- **Linguagem:** Python 3.10+
- **Biblioteca:** `cryptography >= 41.0`
- **Testes:** `pytest`
- **Repositório:** https://github.com/EnzoGRodrigues/pgp-messenger
