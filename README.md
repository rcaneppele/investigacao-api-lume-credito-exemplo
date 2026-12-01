# Investigação de incidente: enumeração em massa na API de uma fintech

> Investigação feita a partir do kit da live "Do alerta ao GitHub", da Comunidade de
> Cibersegurança da Alura. A Lume Crédito é uma **empresa fictícia**: todos os dados são inventados,
> e os IPs pertencem a faixas reservadas para documentação (RFC 5737, RFC 3849 e RFC 2544).

*English summary: SOC investigation of a mass enumeration (BOLA/IDOR) attack against a fictitious
fintech's loan-proposal API, using nginx and application logs. Confirms the alert, builds the
timeline, measures the impact (78,163 third-party proposals exposed), validates containment and
recommends fixes.*

## Resumo executivo

Na madrugada de 23/10/2026, entre **02:19 e 03:08**, um atacante usou uma conta de cliente comum
para baixar **78.163 propostas de crédito de outros clientes** (nome, CPF, renda e valor pedido). A API
de propostas não confere se a proposta pertence a quem pede: bastava trocar o número na URL. O SOC
revogou a sessão e bloqueou a conta às 03:08, e as tentativas de voltar falharam. **Recomendação
imediata:** corrigir a checagem de dono da proposta na API e acionar o jurídico e o DPO para avaliar
a comunicação à ANPD e aos titulares.

## Contexto

O chamado SOC-2026-1047 foi aberto às 02:47 por uma regra de threshold do Elastic Security: mais de
5.000 requisições a `/api/v1/propostas/*` vindas de um mesmo IP em 20 minutos (o alerta registrou
42.292). O plantão da madrugada confirmou o ataque e conteve a conta; esta investigação, do turno da
manhã, mede o impacto e documenta o caso.

| Evidência | Fonte | Fuso horário |
|---|---|---|
| Alerta do SIEM | Elastic Security | UTC |
| Access log da API (00:00 a 06:00) | nginx, formato `main_ext` | BRT (-03:00) |
| Log da aplicação (00:00 a 06:00) | JSON, eventos de autenticação e ações administrativas | UTC |

**Simplificações do laboratório.** Por ser um caso didático, ficaram de fora a classificação TLP do
chamado e deste relatório, o runbook formal do SOC, a cadeia de custódia das evidências (hash na
coleta e registro de quem manuseou cada arquivo) e a lista de indicadores de comprometimento (IoCs)
para outras equipes bloquearem e monitorarem. Numa investigação real, os quatro seriam seguidos.

## Método

Segui as perguntas do chamado, uma de cada vez, usando o terminal (`grep`, `awk`, `sort`, `uniq`), o
`jq` para o log em JSON e um script Python para consolidar o resumo.

```bash
# 1. quem mais fez requisições?
awk '{print $1}' api-propostas-access.log | sort | uniq -c | sort -rn | head

# 4. quantas propostas de outras pessoas foram devolvidas com sucesso?
grep '^203.0.113.47 ' api-propostas-access.log \
  | awk '$9 == 200 {print $7}' | grep -E '^/api/v1/propostas/[0-9]+$' \
  | sort -u | grep -v '/48212$' | wc -l
```

## Achados e evidências

**1. O alerta é real.** O IP `203.0.113.47` fez **89.920 requisições** em 55 minutos, mais que todo o
resto do tráfego da noite somado. Os IPs seguintes (`10.20.x.x`, cerca de 2.160 cada) são o *health
check* do load balancer. Ferramentas: `curl/8.5.0` nos testes manuais e `python-requests/2.32.3` na
automação.

**2. O que foi feito.** O atacante entrou com a própria conta (cliente 88412), abriu a própria
proposta (48212) e testou à mão os ids vizinhos (48213, 48214, 48211, 48215): todos devolveram 200.
A partir daí, um script percorreu os ids em sequência, a cerca de **35 requisições por segundo**.
É uma falha de autorização em nível de objeto (BOLA/IDOR, item 1 do OWASP API Security Top 10).
→ `evidencias/trechos-access-log.txt`

**3. Funcionou.** Das 89.920 requisições, 78.171 voltaram com 200. Descontando as repetições e a
própria proposta do atacante, são **78.163 propostas distintas de terceiros expostas**: 43.753 na
primeira onda (ids crescentes) e 34.410 na segunda (ids decrescentes). As 6.585 respostas 404 são
propostas excluídas e ids acima da maior proposta existente; as 111 respostas 504 são *timeouts*
causados pela própria carga do ataque.

**4. A contenção funcionou.** A partir de 03:08:41, todas as requisições do script recebem 401
(sessão revogada); o script ainda insistiu por mais 2 minutos (5.051 requisições negadas). Às 03:13 e
às 03:14, o atacante tentou entrar de novo e recebeu 403 (conta bloqueada).
→ `evidencias/trechos-app-log.jsonl`

### Linha do tempo

| Horário (BRT) | Evento | Fonte |
|---|---|---|
| 02:19:41 | Login da conta 88412 a partir de `203.0.113.47` com `curl` | access log + app log (05:19:41Z) |
| 02:20:31 | Consulta da própria proposta (48212) | access log |
| 02:22:47 | **Primeira proposta de terceiro exposta** (48213), em teste manual | access log |
| 02:27:06 | Início da enumeração automatizada (`python-requests`), ids crescentes a partir de 48213 | access log |
| 02:32 a 02:49 | Banco sob pressão: pool de conexões esgotado | app log (HikariPool) |
| 02:47:13 | **Alerta do SIEM** (42.292 requisições em 20 minutos) | alerta |
| 02:50:44 | Fim da onda 1 (id 98212; os últimos 5.652 ids não existiam) | access log |
| 02:52:20 | Início da onda 2, ids decrescentes a partir de 48211 | access log |
| 03:08:41 | **Contenção:** sessões revogadas pelo SOC; respostas passam a 401 | app log (06:08:41Z) + access log |
| 03:09:00 | Conta 88412 bloqueada pelo SOC | app log (06:09:00Z) |
| 03:11:02 | Última requisição do script | access log |
| 03:13:40 e 03:14:05 | Novas tentativas de login, recusadas com 403 | access log + app log |

## Recomendações

| Prioridade | Recomendação | Dono |
|---|---|---|
| **Imediata** | Corrigir a API: devolver a proposta só se ela pertencer ao cliente autenticado (checagem de dono no servidor) e revisar as outras rotas com `<id>` | Desenvolvimento (AppSec) |
| **Imediata** | Entregar os números ao jurídico e ao DPO para avaliar a comunicação à ANPD e aos titulares (LGPD) | SOC → Jurídico |
| **Imediata** | Bloquear `203.0.113.47` no WAF | Rede |
| **Curto prazo** | Limitar a taxa de requisições por conta e por IP na API | Plataforma |
| **Curto prazo** | Nova detecção: muitas propostas **distintas** consultadas pela mesma conta, e não só volume por IP (um atacante lento não passa de 5.000 em 20 minutos) | SOC (engenharia de detecção) |
| **Médio prazo** | Registrar no log da aplicação quem consultou cada proposta (hoje só o nginx registra, e sem a conta) | Desenvolvimento |
| **Médio prazo** | Trocar ids sequenciais por identificadores não previsíveis (UUID). Não corrige a falha, mas dificulta a enumeração | Desenvolvimento |

## Decisões e o que deu errado

- **Comecei pelo volume, mas não parei nele.** O segundo e o terceiro IPs com mais requisições
  pareciam suspeitos até eu ver que eram o *health check* do load balancer. Volume alto não é
  sinônimo de ataque.
- **Contei pessoas, e não respostas.** O atacante recebeu **78.169** respostas 200 em consultas de
  proposta, mas o número que vai para o jurídico é o de propostas **distintas** de terceiros:
  **78.163**. A diferença vem das repetições dos testes à mão e da própria proposta do atacante (48212),
  que ele abriu duas vezes. Seis a mais parece pouco, mas esse número vai para a comunicação à ANPD.
- **Fusos horários.** O log da aplicação está em UTC e o do nginx em BRT. Converti tudo para BRT na
  linha do tempo e deixei o horário original entre parênteses.
- **O que não consegui responder:** o log da aplicação não registra consultas, então não sei se o
  atacante usou outras contas a partir de outros IPs. Esse é o próximo passo da investigação.

## Minha extensão

*(espaço para o desafio pós-live: o ataque que o alerta não viu)*

## Como reproduzir

1. Baixe o kit da live "Do alerta ao GitHub" (Comunidade de Cibersegurança da Alura).
2. Em `caso/logs/`, descompacte as evidências:
   ```bash
   gunzip -k *.gz
   ```
3. Rode os comandos da seção "Método" ou o script:
   ```bash
   python3 scripts/resumo_ataque.py api-propostas-access.log 203.0.113.47 --propria 48212
   ```

## Estrutura do repositório

```
├── README.md          # este relatório
├── evidencias/        # trechos dos logs que provam cada achado
└── scripts/           # automação usada na investigação
```

## Referências

- [OWASP API Security Top 10 (2023): API1 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [MITRE ATT&CK T1190: Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [Documentação do módulo de log do nginx](https://nginx.org/en/docs/http/ngx_http_log_module.html)
- [ANPD: comunicação de incidente de segurança](https://www.gov.br/anpd/pt-br/canais_atendimento/agente-de-tratamento/comunicado-de-incidente-de-seguranca-cis)
