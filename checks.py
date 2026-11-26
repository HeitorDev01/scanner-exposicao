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