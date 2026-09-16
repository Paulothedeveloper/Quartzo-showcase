#!/usr/bin/env bash
# Gate de seguranca (repo PUBLICO): bloqueia SEGREDO + DADO PESSOAL no working tree.
# Patterns GENERICOS (sem literal pessoal) para sobreviver a scrub de historico.
set -u
EXCLUDES=(":!*.lock" ":!scripts/check-pii.sh" ":!.github/workflows/security-pii.yml")
fail=0

SECRETS='-----BEGIN (RSA|OPENSSH|EC|PRIVATE)|minisign (secret|encrypted secret) key|AIza[0-9A-Za-z_-]{30,}|sk-[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|gsk_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|ghp_[A-Za-z0-9]{30,}|AKIA[0-9A-Z]{16}'
if git grep -nIE -e "$SECRETS" -- "${EXCLUDES[@]}" 1>&2; then echo ">> SEGREDO acima." 1>&2; fail=1; fi

# DADO PESSOAL: path com prefixo de unidade + e-mail pessoal (gmail/proton). Publico = contato@paulocodex.com.
PII='[A-Za-z]:[\\/](Users[\\/][A-Za-z0-9._-]+|Meu[. ]Drive|VAULTS)|Documents[\\/].*API KEY|[A-Za-z0-9._%+-]+@(gmail\.com|proton\.me|protonmail\.com)'
if git grep -nIE -e "$PII" -- "${EXCLUDES[@]}" 1>&2; then echo ">> DADO PESSOAL acima." 1>&2; fail=1; fi

[ "$fail" -ne 0 ] && { echo "BLOQUEADO: seguranca (segredo/PII)." 1>&2; exit 1; }
echo "check-seguranca: LIMPO."; exit 0
