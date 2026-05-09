"""
tests/test_pgp_messenger.py
===========================
Testes automatizados (pytest) para o simulador PGP.

Para rodar:
    pip install cryptography pytest
    pytest tests/ -v
"""

import pytest
from pgp_messenger import (
    gerar_par_chaves,
    cifrar_chave_sessao,
    decifrar_chave_sessao,
    calcular_hash,
    assinar_mensagem,
    verificar_assinatura,
    cifrar_aes_cbc,
    decifrar_aes_cbc,
    enviar_mensagem_pgp,
    receber_mensagem_pgp,
)
import os
import base64


# ---------------------------------------------------------------------------
# Fixtures compartilhadas
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def chaves_alice():
    return gerar_par_chaves()


@pytest.fixture(scope="module")
def chaves_bob():
    return gerar_par_chaves()


# ---------------------------------------------------------------------------
# Testes — Membro 1: RSA (geração de chaves, cifragem da chave de sessão)
# ---------------------------------------------------------------------------

class TestRSA:
    def test_geracao_chaves(self, chaves_alice):
        privada, publica = chaves_alice
        assert privada is not None
        assert publica is not None

    def test_chaves_diferentes_por_chamada(self):
        priv1, pub1 = gerar_par_chaves()
        priv2, pub2 = gerar_par_chaves()
        # Chaves públicas distintas
        from cryptography.hazmat.primitives import serialization
        pem1 = pub1.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )
        pem2 = pub2.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo
        )
        assert pem1 != pem2

    def test_cifrar_decifrar_chave_sessao(self, chaves_bob):
        privada_bob, publica_bob = chaves_bob
        chave_original = os.urandom(32)
        cifrada = cifrar_chave_sessao(chave_original, publica_bob)
        recuperada = decifrar_chave_sessao(cifrada, privada_bob)
        assert recuperada == chave_original

    def test_chave_sessao_cifrada_diferente_original(self, chaves_bob):
        _, publica_bob = chaves_bob
        chave = os.urandom(32)
        cifrada = cifrar_chave_sessao(chave, publica_bob)
        assert cifrada != chave

    def test_decifrar_com_chave_errada_falha(self, chaves_alice, chaves_bob):
        _, publica_bob = chaves_bob
        privada_alice, _ = chaves_alice
        chave = os.urandom(32)
        cifrada = cifrar_chave_sessao(chave, publica_bob)
        with pytest.raises(Exception):
            decifrar_chave_sessao(cifrada, privada_alice)  # chave errada


# ---------------------------------------------------------------------------
# Testes — Membro 2: Hash SHA-256, assinatura digital, verificação
# ---------------------------------------------------------------------------

class TestHashEAssinatura:
    def test_hash_deterministico(self):
        msg = b"mensagem de teste"
        assert calcular_hash(msg) == calcular_hash(msg)

    def test_hash_diferente_para_msgs_diferentes(self):
        assert calcular_hash(b"abc") != calcular_hash(b"abd")

    def test_hash_tamanho_fixo(self):
        for tamanho in [1, 10, 100, 10000]:
            h = calcular_hash(os.urandom(tamanho))
            assert len(h) == 32  # SHA-256 = 32 bytes

    def test_assinatura_verificacao_valida(self, chaves_alice):
        privada, publica = chaves_alice
        msg = b"mensagem autenticada"
        assinatura = assinar_mensagem(msg, privada)
        assert verificar_assinatura(msg, assinatura, publica) is True

    def test_assinatura_invalida_mensagem_alterada(self, chaves_alice):
        privada, publica = chaves_alice
        msg_original = b"mensagem original"
        assinatura = assinar_mensagem(msg_original, privada)
        msg_alterada = b"mensagem alterada!"
        assert verificar_assinatura(msg_alterada, assinatura, publica) is False

    def test_assinatura_invalida_chave_errada(self, chaves_alice, chaves_bob):
        privada_alice, _ = chaves_alice
        _, publica_bob = chaves_bob
        msg = b"teste de chave errada"
        assinatura = assinar_mensagem(msg, privada_alice)
        # Verifica com chave pública de Bob (errada)
        assert verificar_assinatura(msg, assinatura, publica_bob) is False

    def test_assinatura_unica_por_execucao(self, chaves_alice):
        privada, _ = chaves_alice
        msg = b"mesma mensagem"
        # PSS usa sal aleatório — assinaturas distintas mas ambas válidas
        sig1 = assinar_mensagem(msg, privada)
        sig2 = assinar_mensagem(msg, privada)
        assert sig1 != sig2


# ---------------------------------------------------------------------------
# Testes — Membro 3: AES-CBC, fluxo completo, detecção de adulteração
# ---------------------------------------------------------------------------

class TestAESEFluxoCompleto:
    def test_cifrar_decifrar_aes(self):
        chave = os.urandom(32)
        dados = b"dados confidenciais para cifrar"
        iv, cifrado = cifrar_aes_cbc(dados, chave)
        decifrado = decifrar_aes_cbc(iv, cifrado, chave)
        assert decifrado == dados

    def test_aes_iv_aleatorio(self):
        chave = os.urandom(32)
        dados = b"mesma mensagem"
        iv1, _ = cifrar_aes_cbc(dados, chave)
        iv2, _ = cifrar_aes_cbc(dados, chave)
        assert iv1 != iv2  # IV deve ser único por cifragem

    def test_aes_chave_errada_falha(self):
        chave = os.urandom(32)
        chave_errada = os.urandom(32)
        dados = b"dados secretos"
        iv, cifrado = cifrar_aes_cbc(dados, chave)
        resultado = decifrar_aes_cbc(iv, cifrado, chave_errada)
        assert resultado != dados  # conteúdo corrompido

    def test_fluxo_pgp_completo(self, chaves_alice, chaves_bob):
        privada_alice, publica_alice = chaves_alice
        privada_bob, publica_bob = chaves_bob
        mensagem = "Mensagem de teste completa com PGP!"
        pacote = enviar_mensagem_pgp(mensagem, privada_alice, publica_bob)
        recebida = receber_mensagem_pgp(pacote, privada_bob, publica_alice)
        assert recebida == mensagem

    def test_fluxo_pgp_mensagem_longa(self, chaves_alice, chaves_bob):
        privada_alice, publica_alice = chaves_alice
        privada_bob, publica_bob = chaves_bob
        mensagem = "A" * 5000  # 5000 caracteres
        pacote = enviar_mensagem_pgp(mensagem, privada_alice, publica_bob)
        recebida = receber_mensagem_pgp(pacote, privada_bob, publica_alice)
        assert recebida == mensagem

    def test_adulteracao_payload_detectada(self, chaves_alice, chaves_bob):
        privada_alice, publica_alice = chaves_alice
        privada_bob, publica_bob = chaves_bob
        mensagem = "Mensagem que Trudy tentará adulterar"
        pacote = enviar_mensagem_pgp(mensagem, privada_alice, publica_bob)
        # Trudy modifica o payload
        pacote_adulterado = dict(pacote)
        payload_bytes = bytearray(base64.b64decode(pacote_adulterado["payload_cifrado"]))
        payload_bytes[15] ^= 0xAB
        pacote_adulterado["payload_cifrado"] = base64.b64encode(bytes(payload_bytes)).decode()
        resultado = receber_mensagem_pgp(pacote_adulterado, privada_bob, publica_alice)
        assert resultado is None  # deve detectar adulteração

    def test_chave_sessao_adulterada_detectada(self, chaves_alice, chaves_bob):
        privada_alice, publica_alice = chaves_alice
        privada_bob, publica_bob = chaves_bob
        mensagem = "Mensagem com chave adulterada"
        pacote = enviar_mensagem_pgp(mensagem, privada_alice, publica_bob)
        pacote_adulterado = dict(pacote)
        cs_bytes = bytearray(base64.b64decode(pacote_adulterado["chave_sessao_cifrada"]))
        cs_bytes[0] ^= 0xFF
        pacote_adulterado["chave_sessao_cifrada"] = base64.b64encode(bytes(cs_bytes)).decode()
        resultado = receber_mensagem_pgp(pacote_adulterado, privada_bob, publica_alice)
        assert resultado is None

    def test_destinatario_errado_nao_decifra(self, chaves_alice, chaves_bob):
        privada_alice, publica_alice = chaves_alice
        privada_bob, publica_bob = chaves_bob
        privada_terceiro, _ = gerar_par_chaves()
        mensagem = "Somente Bob deve ler isto"
        # Cifrado para Bob, tentativa de decifragem por terceiro
        pacote = enviar_mensagem_pgp(mensagem, privada_alice, publica_bob)
        resultado = receber_mensagem_pgp(pacote, privada_terceiro, publica_alice)
        assert resultado is None
