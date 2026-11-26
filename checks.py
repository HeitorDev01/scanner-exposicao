"""
checks.py

Fase 2 do projeto: checagens que encontram problemas REAIS de
configuracao, sem depender do que o Shodan ja catalogou.

Tres grupos de checagem:
1. Certificado SSL/TLS  - expirado, invalido, perto de vencer
2. Headers de seguranca - HSTS, CSP, X-Frame-Options etc.
3. E-mail (SPF/DMARC)   - protecao contra falsificacao do dominio

Cada checagem devolve "achados" (dicionarios) com gravidade,
explicacao em portugues simples e como corrigir.

Por que o codigo esta dividido em dois tipos de funcao:
- coletar_*  -> falam com a internet (certificado, DNS)
- analisar_* -> so recebem dados e decidem o que e problema

Essa separacao permite testar toda a logica de decisao sem internet.

Sobre autorizacao: estas checagens usam o mesmo tipo de acesso que um
navegador ou um servidor de e-mail ja fazem (abrir a pagina HTTPS e
consultar DNS publico). Nao e varredura de portas nem tentativa de
exploracao.
"""
import re
import socket
import ssl
import time

import dns.exception
import dns.resolver

ORDEM_GRAVIDADE = {"ALTA": 0, "MEDIA": 1, "BAIXA": 2, "INFO": 3}

def _achado(gravidade, titulo, o_que_e, por_que_importa, como_corrigir):
    """Monta um achado no formato padrao usado pelo relatorio."""
    return {
        "gravidade": gravidade,
        "titulo": titulo,
        "o_que_e": o_que_e,
        "por_que_importa": por_que_importa,
        "como_corrigir": como_corrigir,
    }


# ----------------------------------------------------------------------
# 1. CERTIFICADO SSL/TLS
# ----------------------------------------------------------------------

def coletar_info_certificado(dominio: str, porta: int = 443, timeout: int = 8) -> dict:
    """
    Abre uma conexao HTTPS normal e le o certificado do servidor.

    O campo "status" resume o que aconteceu:
      - "ok"                   conectou e o certificado e valido
      - "certificado_invalido" conectou, mas o certificado tem problema
      - "tls_falhou"           o servidor recusou a negociacao segura
      - "indisponivel"         nao conseguiu nem conectar na porta
    """
    info = {
        "status": "indisponivel",
        "dias_restantes": None,
        "expira_em": None,
        "tls_versao": None,
        "erro": None,
    }
    contexto = ssl.create_default_context()

    try:
        with socket.create_connection((dominio, porta), timeout=timeout) as sock:
            with contexto.wrap_socket(sock, server_hostname=dominio) as ssock:
                cert = ssock.getpeercert()
                info["tls_versao"] = ssock.version()

        expira = ssl.cert_time_to_seconds(cert["notAfter"])
        info["status"] = "ok"
        info["expira_em"] = time.strftime("%d/%m/%Y", time.localtime(expira))
        info["dias_restantes"] = int((expira - time.time()) // 86400)

    except ssl.SSLCertVerificationError as erro:
        # precisa vir ANTES do SSLError generico (e um caso particular dele)
        info["status"] = "certificado_invalido"
        info["erro"] = erro.verify_message or str(erro)
    except ssl.SSLError as erro:
        info["status"] = "tls_falhou"
        info["erro"] = str(erro)
    except OSError as erro:
        # timeout, conexao recusada, DNS que nao resolve...
        info["erro"] = str(erro)

    return info

def analisar_certificado(info: dict) -> list[dict]:
    """Transforma os dados do certificado em achados."""
    status = info["status"]
    erro = (info.get("erro") or "").strip()

    if status == "indisponivel":
        return [
            _achado(
                "ALTA",
                "HTTPS indisponivel",
                "Nao foi possivel conectar na porta 443 (HTTPS) do site.",
                "Sem HTTPS, tudo que o visitante envia (senhas, formularios, "
                "dados de pagamento) viaja sem protecao, e os navegadores "
                "mostram o aviso de 'site nao seguro'.",
                "Instale um certificado no servidor (o Let's Encrypt e gratuito "
                "e a maioria das hospedagens ativa com um clique). Se o site ja "
                "tem HTTPS e isso foi uma falha momentanea, rode a verificacao "
                "de novo.",
            )
        ]

    if status == "tls_falhou":
        return [
            _achado(
                "MEDIA",
                "Servidor recusou a conexao segura moderna",
                "O servidor nao completou a negociacao HTTPS com um cliente "
                "atual (TLS 1.2 ou superior).",
                "Isso costuma indicar protocolo antigo e inseguro (TLS 1.0/1.1) "
                "ou configuracao incorreta do HTTPS. Navegadores atuais tambem "
                "podem recusar o acesso ao site.",
                "Peca ao provedor de hospedagem para habilitar TLS 1.2 e 1.3 e "
                "desativar versoes antigas. Detalhe tecnico: " + erro,
            )
        ]

    if status == "certificado_invalido":
        msg = erro.lower()
        if "expired" in msg:
            return [
                _achado(
                    "ALTA",
                    "Certificado SSL expirado",
                    "O certificado HTTPS do site esta vencido.",
                    "Os navegadores bloqueiam o acesso com um aviso vermelho "
                    "assustador. Visitantes e clientes deixam de confiar no site.",
                    "Renove o certificado. Se usa Let's Encrypt, verifique por que "
                    "a renovacao automatica falhou.",
                )
            ]
        if "hostname" in msg or "mismatch" in msg:
            return [
                _achado(
                    "ALTA",
                    "Certificado nao corresponde ao dominio",
                    "O certificado instalado foi emitido para outro nome de dominio.",
                    "Os navegadores mostram aviso de seguranca ao acessar o site, "
                    "e isso tambem e um sinal comum de configuracao errada.",
                    "Emita um certificado que inclua este dominio (e o 'www', se "
                    "usado) e instale no servidor.",
                )
            ]
        if "self" in msg:
            return [
                _achado(
                    "ALTA",
                    "Certificado autoassinado",
                    "O certificado foi criado pelo proprio servidor, sem validacao "
                    "de uma autoridade confiavel.",
                    "Nenhum navegador confia nesse tipo de certificado: o visitante "
                    "ve um aviso de seguranca, e fica facil para um atacante "
                    "se passar pelo site.",
                    "Troque por um certificado de uma autoridade reconhecida "
                    "(o Let's Encrypt e gratuito).",
                )
            ]
        if "issuer" in msg:
            return [
                _achado(
                    "MEDIA",
                    "Cadeia do certificado incompleta",
                    "O servidor nao envia todos os certificados intermediarios "
                    "necessarios para validar o HTTPS.",
                    "Alguns navegadores e aplicativos (principalmente no celular) "
                    "podem mostrar erro de seguranca, enquanto outros funcionam.",
                    "Instale o certificado completo (fullchain) no servidor, "
                    "incluindo os intermediarios. Se o erro aparecer em todos os "
                    "sites que voce testa, pode ser antivirus ou rede da empresa "
                    "inspecionando HTTPS no seu computador.",
                )
            ]
        return [
            _achado(
                "ALTA",
                "Certificado SSL invalido",
                "O certificado HTTPS do site nao passou na validacao.",
                "Navegadores mostram aviso de seguranca e visitantes perdem a "
                "confianca no site.",
                "Revise a instalacao do certificado. Detalhe tecnico: " + erro,
            )
        ]

    # status == "ok": certificado valido, so falta ver se esta perto de vencer
    dias = info["dias_restantes"]
    if dias is not None and dias <= 30:
        return [
            _achado(
                "MEDIA",
                f"Certificado SSL vence em {dias} dia(s)",
                f"O certificado HTTPS expira em {info['expira_em']}.",
                "Se ele vencer sem renovacao, o site passa a exibir aviso "
                "de seguranca para todos os visitantes.",
                "Renove o certificado agora e confirme que a renovacao "
                "automatica esta funcionando.",
            )
        ]
    return []