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

# ----------------------------------------------------------------------
# 2. HEADERS DE SEGURANCA
# ----------------------------------------------------------------------

def analisar_headers(headers: dict, status_https: str) -> list[dict]:
    """
    Procura headers de seguranca que deveriam existir e nao existem.

    status_https vem da checagem do certificado. O HSTS so faz sentido
    (e so e enviado) quando o HTTPS funciona, entao so cobramos esse
    header quando o status e "ok" - assim evitamos falso alarme.
    """
    if not headers:
        return []  # o site nao respondeu, nao ha o que analisar

    h = {chave.lower(): valor for chave, valor in headers.items()}
    csp = h.get("content-security-policy", "")
    achados = []

    if status_https == "ok" and "strict-transport-security" not in h:
        achados.append(
            _achado(
                "MEDIA",
                "Header HSTS ausente",
                "O site nao instrui o navegador a usar sempre HTTPS "
                "(header Strict-Transport-Security).",
                "Um atacante na mesma rede do visitante (Wi-Fi publico, por "
                "exemplo) pode forcar o acesso sem criptografia e interceptar dados.",
                "Adicione o header: Strict-Transport-Security: "
                "max-age=31536000; includeSubDomains",
            )
        )

    if not csp:
        achados.append(
            _achado(
                "MEDIA",
                "Content-Security-Policy ausente",
                "O site nao define uma politica sobre quais scripts e "
                "recursos o navegador pode carregar.",
                "E a principal defesa contra XSS: sem ela, se um atacante "
                "conseguir injetar um script na pagina, o navegador executa.",
                "Comece com uma politica simples, por exemplo: "
                "Content-Security-Policy: default-src 'self' (e ajuste "
                "conforme os recursos que o site realmente usa).",
            )
        )

    if "x-frame-options" not in h and "frame-ancestors" not in csp.lower():
        achados.append(
            _achado(
                "BAIXA",
                "Protecao contra clickjacking ausente",
                "O site pode ser exibido dentro de um iframe em outro site.",
                "Um atacante pode esconder o seu site atras de uma pagina falsa "
                "e enganar o visitante para clicar em botoes sem perceber.",
                "Adicione o header: X-Frame-Options: SAMEORIGIN",
            )
        )

    if "x-content-type-options" not in h:
        achados.append(
            _achado(
                "BAIXA",
                "Header X-Content-Type-Options ausente",
                "O navegador pode tentar 'adivinhar' o tipo de arquivos "
                "enviados pelo site.",
                "Isso pode fazer um arquivo inofensivo ser tratado como script "
                "em certos ataques de upload.",
                "Adicione o header: X-Content-Type-Options: nosniff",
            )
        )

    if "referrer-policy" not in h:
        achados.append(
            _achado(
                "BAIXA",
                "Referrer-Policy ausente",
                "O site nao controla quanta informacao da URL e enviada "
                "para outros sites quando o visitante clica num link.",
                "Enderecos internos (com ids, tokens ou nomes de pagina "
                "sensiveis) podem vazar para sites de terceiros.",
                "Adicione o header: Referrer-Policy: strict-origin-when-cross-origin",
            )
        )

    servidor = h.get("server", "")
    if re.search(r"\d+\.\d+", servidor):
        achados.append(
            _achado(
                "BAIXA",
                "Versao do servidor exposta",
                f"O site informa publicamente o software e a versao ({servidor}).",
                "Facilita a vida do atacante: ele sabe exatamente quais falhas "
                "conhecidas procurar para essa versao.",
                "Configure o servidor para esconder a versao (no Apache: "
                "ServerTokens Prod; no Nginx: server_tokens off) e mantenha o "
                "software sempre atualizado.",
            )
        )

    if "x-powered-by" in h:
        achados.append(
            _achado(
                "BAIXA",
                "Tecnologia do site exposta (X-Powered-By)",
                f"O site informa a tecnologia que usa ({h['x-powered-by']}).",
                "Entrega ao atacante uma pista sobre quais ataques tentar.",
                "Remova o header X-Powered-By na configuracao do servidor "
                "ou da aplicacao.",
            )
        )

    return achados

# ----------------------------------------------------------------------
# 3. E-MAIL: SPF E DMARC
# ----------------------------------------------------------------------

def _consultar_txt(nome: str) -> list[str]:
    """Devolve os registros TXT de um nome DNS (lista vazia se nao existir)."""
    try:
        respostas = dns.resolver.resolve(nome, "TXT", lifetime=8)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    return [b"".join(r.strings).decode("utf-8", "replace") for r in respostas]


def coletar_registros_email(dominio: str) -> dict:
    """
    Consulta no DNS publico os registros SPF e DMARC do dominio.

    SPF e DMARC ficam no dominio principal, nao em "www.", entao
    se a pessoa digitou www.exemplo.com.br consultamos exemplo.com.br.
    """
    dominio_email = dominio[4:] if dominio.startswith("www.") else dominio
    resultado = {"dominio": dominio_email, "spf": None, "dmarc": None, "erro": None}

    try:
        for texto in _consultar_txt(dominio_email):
            if texto.lower().startswith("v=spf1"):
                resultado["spf"] = texto
                break
        for texto in _consultar_txt(f"_dmarc.{dominio_email}"):
            if texto.lower().startswith("v=dmarc1"):
                resultado["dmarc"] = texto
                break
    except dns.exception.DNSException as erro:
        # timeout, servidor DNS fora do ar... NAO e o mesmo que "nao existe"
        resultado["erro"] = str(erro) or type(erro).__name__

    return resultado

def analisar_email(info: dict) -> list[dict]:
    """Transforma os registros SPF/DMARC em achados."""
    if info["erro"]:
        return [
            _achado(
                "INFO",
                "Checagem de e-mail nao concluida",
                "Nao foi possivel consultar o DNS para verificar SPF e DMARC.",
                "Sem essa consulta nao da para saber se o dominio esta protegido "
                "contra falsificacao de e-mail.",
                "Rode a verificacao novamente mais tarde.",
            )
        ]

    achados = []
    dominio = info["dominio"]
    spf = info["spf"]
    dmarc = info["dmarc"]

    if not spf:
        achados.append(
            _achado(
                "MEDIA",
                "SPF ausente",
                f"O dominio {dominio} nao tem registro SPF no DNS.",
                "Qualquer pessoa pode enviar e-mails fingindo ser alguem do seu "
                "dominio (golpes de falso boleto, falso pedido de pagamento). "
                "Isso vale mesmo que o dominio nao envie e-mail.",
                "Crie um registro TXT no DNS. Exemplo para quem usa o Google "
                "Workspace: v=spf1 include:_spf.google.com ~all. Se o dominio "
                "nunca envia e-mail: v=spf1 -all",
            )
        )
    else:
        partes = spf.lower().split()
        if "+all" in partes or "all" in partes:
            achados.append(
                _achado(
                    "ALTA",
                    "SPF permite qualquer servidor enviar e-mail",
                    "O registro SPF termina com '+all', que autoriza o mundo "
                    "inteiro a enviar e-mail em nome do dominio.",
                    "Na pratica o SPF existe mas nao protege nada.",
                    "Troque o final do registro por '~all' (ou '-all' quando "
                    "tiver certeza de todos os servidores que enviam e-mail).",
                )
            )
        elif "?all" in partes:
            achados.append(
                _achado(
                    "MEDIA",
                    "SPF em modo neutro",
                    "O registro SPF termina com '?all', que nao diz se e-mails "
                    "de outros servidores devem ser aceitos ou rejeitados.",
                    "A protecao contra falsificacao fica praticamente desligada.",
                    "Troque o final do registro por '~all' ou '-all'.",
                )
            )

    if not dmarc:
        achados.append(
            _achado(
                "MEDIA",
                "DMARC ausente",
                f"O dominio {dominio} nao tem politica DMARC.",
                "Sem DMARC, os provedores de e-mail nao sabem o que fazer com "
                "mensagens falsificadas em nome do dominio, e voce nao recebe "
                "nenhum aviso quando alguem tenta isso.",
                "Crie um registro TXT em _dmarc." + dominio + " com, por exemplo: "
                "v=DMARC1; p=none; rua=mailto:seu-email@" + dominio + " (comece "
                "em 'none' para monitorar e endureca depois).",
            )
        )
    else:
        politica = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dmarc.lower())
        if politica and politica.group(1) == "none":
            achados.append(
                _achado(
                    "BAIXA",
                    "DMARC apenas monitorando",
                    "A politica DMARC esta em 'p=none': ela observa, mas nao "
                    "bloqueia e-mails falsificados.",
                    "E um bom primeiro passo, mas a falsificacao do dominio "
                    "continua passando.",
                    "Depois de acompanhar os relatorios por algumas semanas, "
                    "mude para p=quarantine e, por fim, p=reject.",
                )
            )

    return achados

# ----------------------------------------------------------------------
# JUNTANDO TUDO
# ----------------------------------------------------------------------

def executar_checagens(dominio: str, headers: dict) -> list[dict]:
    """Roda as tres checagens e devolve os achados, do mais grave ao menos."""
    info_cert = coletar_info_certificado(dominio)
    info_email = coletar_registros_email(dominio)

    achados = []
    achados += analisar_certificado(info_cert)
    achados += analisar_headers(headers, info_cert["status"])
    achados += analisar_email(info_email)

    achados.sort(key=lambda a: ORDEM_GRAVIDADE[a["gravidade"]])
    return achados


if __name__ == "__main__":
    from http_info import get_http_headers

    alvo = input("Digite o dominio (ex: example.com): ").strip().lower()

    print("\nBuscando headers...")
    cabecalhos = get_http_headers(alvo)

    print("Rodando checagens (certificado, headers, e-mail)...\n")
    resultado = executar_checagens(alvo, cabecalhos)

    if not resultado:
        print("Nenhum achado nas checagens realizadas.")
    for item in resultado:
        print(f"[{item['gravidade']}] {item['titulo']}")
        print(f"    Como corrigir: {item['como_corrigir']}\n")