"""
pgp_messenger.py
================
Caso de uso completo de proteção PGP em um simulador de troca de mensagens.

Fluxo implementado (baseado em Kurose & Ross, Cap. 8, slide 30):
  Remetente:
    1. Gera chave de sessão AES-256 aleatória (K_S)
    2. Calcula SHA-256 da mensagem
    3. Assina o hash com sua chave privada RSA (assinatura digital)
    4. Cifra {mensagem + assinatura} com AES-256-CBC usando K_S
    5. Cifra K_S com a chave pública RSA do destinatário (RSA-OAEP)
    6. Monta o pacote final

  Destinatário:
    1. Decifra K_S com sua chave privada RSA
    2. Decifra o conteúdo AES com K_S
    3. Separa mensagem e assinatura
    4. Verifica assinatura com a chave pública do remetente
    5. Confirma integridade via SHA-256

Requisitos:
    pip install cryptography
"""

import os
import json
import base64
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


def gerar_par_chaves(tamanho_bits: int = 2048) -> tuple[RSAPrivateKey, RSAPublicKey]:
    """
    Gera um par de chaves RSA.
    Retorna (chave_privada, chave_publica).
    """
    chave_privada = rsa.generate_private_key(
        public_exponent=65537,
        key_size=tamanho_bits,
        backend=default_backend()
    )
    chave_publica = chave_privada.public_key()
    return chave_privada, chave_publica


def serializar_chave_publica(chave_publica: RSAPublicKey) -> bytes:
    """Serializa a chave pública em formato PEM para distribuição."""
    return chave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


def carregar_chave_publica(pem: bytes) -> RSAPublicKey:
    """Carrega uma chave pública a partir de bytes PEM."""
    return serialization.load_pem_public_key(pem, backend=default_backend())


def cifrar_chave_sessao(chave_sessao: bytes, chave_publica: RSAPublicKey) -> bytes:
    """
    Cifra a chave de sessão AES com a chave pública RSA do destinatário.
    Usa RSA-OAEP com SHA-256 (padrão seguro moderno).
    """
    return chave_publica.encrypt(
        chave_sessao,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def decifrar_chave_sessao(chave_sessao_cifrada: bytes, chave_privada: RSAPrivateKey) -> bytes:
    """
    Decifra a chave de sessão usando a chave privada RSA do destinatário.
    """
    return chave_privada.decrypt(
        chave_sessao_cifrada,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )



def calcular_hash(mensagem: bytes) -> bytes:
    """
    Calcula o hash SHA-256 da mensagem.
    Retorna o digest de 32 bytes.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update(mensagem)
    return digest.finalize()


def assinar_mensagem(mensagem: bytes, chave_privada: RSAPrivateKey) -> bytes:
    """
    Gera assinatura digital da mensagem usando RSA + PSS + SHA-256.
    O remetente usa sua chave PRIVADA para assinar.
    Retorna a assinatura em bytes.
    """
    assinatura = chave_privada.sign(
        mensagem,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    return assinatura


def verificar_assinatura(mensagem: bytes, assinatura: bytes, chave_publica: RSAPublicKey) -> bool:
    """
    Verifica a assinatura digital usando a chave PÚBLICA do remetente.
    Retorna True se válida, False caso contrário.
    """
    try:
        chave_publica.verify(
            assinatura,
            mensagem,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


def cifrar_aes_cbc(dados: bytes, chave_sessao: bytes) -> tuple[bytes, bytes]:
    """
    Cifra dados usando AES-256 em modo CBC.
    Gera um IV aleatório de 16 bytes.
    Retorna (iv, dados_cifrados).
    """
    iv = os.urandom(16)
    # Padding PKCS7 manual para blocos de 16 bytes
    tamanho_bloco = 16
    padding_len = tamanho_bloco - (len(dados) % tamanho_bloco)
    dados_padded = dados + bytes([padding_len] * padding_len)

    cipher = Cipher(
        algorithms.AES(chave_sessao),
        modes.CBC(iv),
        backend=default_backend()
    )
    encryptor = cipher.encryptor()
    dados_cifrados = encryptor.update(dados_padded) + encryptor.finalize()
    return iv, dados_cifrados


def decifrar_aes_cbc(iv: bytes, dados_cifrados: bytes, chave_sessao: bytes) -> bytes:
    """
    Decifra dados AES-256-CBC.
    Remove o padding PKCS7 e retorna os dados originais.
    """
    cipher = Cipher(
        algorithms.AES(chave_sessao),
        modes.CBC(iv),
        backend=default_backend()
    )
    decryptor = cipher.decryptor()
    dados_padded = decryptor.update(dados_cifrados) + decryptor.finalize()
    # Remove padding PKCS7
    padding_len = dados_padded[-1]
    return dados_padded[:-padding_len]


# ---------------------------------------------------------------------------
# Fluxo completo PGP — envio e recebimento
# ---------------------------------------------------------------------------

def enviar_mensagem_pgp(
    mensagem: str,
    chave_privada_remetente: RSAPrivateKey,
    chave_publica_destinatario: RSAPublicKey
) -> dict:
    """
    Monta um pacote PGP completo com:
      - Confidencialidade (AES-256-CBC + RSA-OAEP)
      - Autenticidade e integridade (assinatura digital RSA-PSS + SHA-256)

    Retorna um dicionário com todos os campos do pacote (base64 para transporte).
    """
    mensagem_bytes = mensagem.encode("utf-8")

    # 1. Assina a mensagem com a chave privada do remetente
    assinatura = assinar_mensagem(mensagem_bytes, chave_privada_remetente)

    # 2. Monta payload: mensagem + assinatura (separados por tamanho)
    tamanho_assinatura = len(assinatura).to_bytes(4, "big")
    payload = tamanho_assinatura + assinatura + mensagem_bytes

    # 3. Gera chave de sessão AES-256 (32 bytes)
    chave_sessao = os.urandom(32)

    # 4. Cifra o payload com AES-256-CBC
    iv, payload_cifrado = cifrar_aes_cbc(payload, chave_sessao)

    # 5. Cifra a chave de sessão com RSA-OAEP (chave pública do destinatário)
    chave_sessao_cifrada = cifrar_chave_sessao(chave_sessao, chave_publica_destinatario)

    # 6. Monta pacote final (campos em base64 para facilitar serialização)
    pacote = {
        "iv": base64.b64encode(iv).decode(),
        "payload_cifrado": base64.b64encode(payload_cifrado).decode(),
        "chave_sessao_cifrada": base64.b64encode(chave_sessao_cifrada).decode(),
    }

    print(f"[REMETENTE] Mensagem assinada e cifrada com sucesso.")
    print(f"[REMETENTE] Tamanho do payload cifrado: {len(payload_cifrado)} bytes")
    return pacote


def receber_mensagem_pgp(
    pacote: dict,
    chave_privada_destinatario: RSAPrivateKey,
    chave_publica_remetente: RSAPublicKey
) -> str | None:
    """
    Processa um pacote PGP recebido:
      1. Decifra a chave de sessão com RSA
      2. Decifra o payload com AES
      3. Verifica a assinatura digital
      4. Retorna a mensagem original se tudo válido, None caso contrário.
    """
    # Decodifica base64
    iv = base64.b64decode(pacote["iv"])
    payload_cifrado = base64.b64decode(pacote["payload_cifrado"])
    chave_sessao_cifrada = base64.b64decode(pacote["chave_sessao_cifrada"])

    # 1. Decifra chave de sessão com chave privada do destinatário
    try:
        chave_sessao = decifrar_chave_sessao(chave_sessao_cifrada, chave_privada_destinatario)
    except Exception as e:
        print(f"[DESTINATARIO] ERRO ao decifrar chave de sessão: {e}")
        return None

    # 2. Decifra payload com AES-CBC
    try:
        payload = decifrar_aes_cbc(iv, payload_cifrado, chave_sessao)
    except Exception as e:
        print(f"[DESTINATARIO] ERRO ao decifrar payload AES: {e}")
        return None

    # 3. Separa assinatura e mensagem
    tamanho_assinatura = int.from_bytes(payload[:4], "big")
    assinatura = payload[4: 4 + tamanho_assinatura]
    mensagem_bytes = payload[4 + tamanho_assinatura:]

    # 4. Verifica assinatura com chave pública do remetente
    valida = verificar_assinatura(mensagem_bytes, assinatura, chave_publica_remetente)

    if valida:
        mensagem = mensagem_bytes.decode("utf-8")
        print(f"[DESTINATARIO] Assinatura VÁLIDA. Mensagem autêntica e íntegra.")
        return mensagem
    else:
        print(f"[DESTINATARIO] ALERTA: Assinatura INVÁLIDA! Mensagem pode ter sido adulterada.")
        return None


# ---------------------------------------------------------------------------
# Demonstração — execução principal
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 60)
    print("  SIMULADOR DE MENSAGENS SEGURAS — ESQUEMA PGP")
    print("  Baseado em Kurose & Ross, Cap. 8")
    print("=" * 60)

    # --- Setup: geração de chaves para Alice e Bob ---
    print("\n[SETUP] Gerando pares de chaves RSA 2048 bits...")
    privada_alice, publica_alice = gerar_par_chaves()
    privada_bob,   publica_bob   = gerar_par_chaves()
    print("[SETUP] Chaves de Alice e Bob geradas com sucesso.\n")

    # --- Alice envia mensagem segura para Bob ---
    mensagem_original = (
        "Olá Bob! Esta mensagem está protegida com criptografia PGP: "
        "confidencialidade via AES-256, autenticidade via assinatura RSA."
    )
    print(f"[ALICE] Mensagem original:\n  \"{mensagem_original}\"\n")

    pacote = enviar_mensagem_pgp(
        mensagem=mensagem_original,
        chave_privada_remetente=privada_alice,
        chave_publica_destinatario=publica_bob
    )

    print(f"\n[CANAL] Pacote transmitido (trecho do payload cifrado):")
    print(f"  {pacote['payload_cifrado'][:60]}...\n")

    # --- Bob recebe e decifra ---
    mensagem_recebida = receber_mensagem_pgp(
        pacote=pacote,
        chave_privada_destinatario=privada_bob,
        chave_publica_remetente=publica_alice
    )

    if mensagem_recebida:
        print(f"\n[BOB] Mensagem recebida:\n  \"{mensagem_recebida}\"")
        assert mensagem_recebida == mensagem_original, "ERRO: mensagens não coincidem!"
        print("\n[OK] Mensagem decifrada coincide com o original. Teste passou!")

    # --- Simula adulteração da mensagem por Trudy ---
    print("\n" + "=" * 60)
    print("  TESTE DE ADULTERAÇÃO (ataque de Trudy)")
    print("=" * 60)
    pacote_adulterado = dict(pacote)
    # Trudy altera alguns bytes do payload cifrado
    payload_bytes = bytearray(base64.b64decode(pacote_adulterado["payload_cifrado"]))
    payload_bytes[10] ^= 0xFF  # flipa bits
    pacote_adulterado["payload_cifrado"] = base64.b64encode(bytes(payload_bytes)).decode()

    print("\n[TRUDY] Pacote adulterado enviado para Bob...\n")
    resultado = receber_mensagem_pgp(
        pacote=pacote_adulterado,
        chave_privada_destinatario=privada_bob,
        chave_publica_remetente=publica_alice
    )
    if resultado is None:
        print("[OK] Adulteração detectada corretamente. Integridade protegida!")
