#!/usr/bin/env python3
"""Resume a atividade de um IP no access log da API de propostas (caso SOC-2026-1047).

Uso: python3 resumo_ataque.py <access.log> <ip> [--propria ID ...]

--propria: ids de propostas que pertencem à própria conta usada pelo IP; não contam como vazamento.
Só usa a biblioteca padrão do Python.
"""
import argparse
import re
from collections import Counter

# Formato main_ext do nginx: combined + tempos do upstream
LINHA = re.compile(
    r'(?P<ip>\S+) - \S+ \[(?P<hora>[^\]]+)\] "(?P<metodo>\S+) (?P<caminho>\S+) \S+" '
    r'(?P<status>\d{3}) (?P<bytes>\d+) "[^"]*" "(?P<ua>[^"]*)"'
)
DETALHE_PROPOSTA = re.compile(r"^/api/v1/propostas/(\d+)$")


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("log")
    ap.add_argument("ip")
    ap.add_argument("--propria", nargs="*", default=[], help="ids de propostas da própria conta")
    a = ap.parse_args()

    total = 0
    primeira = ultima = None
    por_status = Counter()
    por_minuto = Counter()
    agentes = Counter()
    vazadas = set()        # ids distintos devolvidos com 200: cada id é uma pessoa exposta
    nao_casou = 0

    with open(a.log, encoding="utf-8") as f:
        for linha in f:
            m = LINHA.match(linha)
            if not m:
                nao_casou += 1
                continue
            if m["ip"] != a.ip:
                continue
            total += 1
            primeira = primeira or m["hora"]
            ultima = m["hora"]
            por_status[m["status"]] += 1
            por_minuto[m["hora"][12:17]] += 1
            agentes[m["ua"]] += 1
            d = DETALHE_PROPOSTA.match(m["caminho"])
            if d and m["metodo"] == "GET" and m["status"] == "200" and d[1] not in a.propria:
                vazadas.add(d[1])

    print(f"IP analisado: {a.ip}")
    print(f"Total de requisições: {total}")
    print(f"Primeira: {primeira}")
    print(f"Última:   {ultima}")
    print("\nUser agents:")
    for ua, n in agentes.most_common():
        print(f"  {n:>7}  {ua}")
    print("\nRequisições por status:")
    for status, n in sorted(por_status.items()):
        print(f"  {status}: {n}")
    print(f"\nPropostas de terceiros expostas (ids distintos com 200): {len(vazadas)}")
    print("\nTop 5 minutos com mais requisições:")
    for minuto, n in por_minuto.most_common(5):
        print(f"  {minuto}: {n}")
    if nao_casou:
        print(f"\nAtenção: {nao_casou} linhas do log não seguiram o formato esperado e foram ignoradas.")


if __name__ == "__main__":
    main()
