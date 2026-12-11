.PHONY: check dev dev-down dev-logs dev-ca dev-ca-issue

export CSR OUT

check:
	$(MAKE) -C api-service check
	$(MAKE) -C key-certificate-service check
	$(MAKE) -C signature-activation-service check
	$(MAKE) -C document-signing-service check
	$(MAKE) -C web-portal check

dev:
	docker compose up -d --wait --wait-timeout 300
	@echo "SignBird portal available at http://127.0.0.1:5173/"

dev-down:
	docker compose --profile external-ca down

dev-logs:
	docker compose logs -f

dev-ca:
	docker compose up -d --wait --wait-timeout 90 step-ca

dev-ca-issue:
	@set -eu; \
	case "$$CSR" in '~/'*) CSR="$$HOME/$${CSR#??}";; esac; \
	case "$$OUT" in '~/'*) OUT="$$HOME/$${OUT#??}";; esac; \
	test -f "$$CSR" && test -n "$$OUT" || { echo 'Usage: make dev-ca-issue CSR=request.csr OUT=output-directory' >&2; exit 1; }; \
	mkdir -p "$$OUT"; \
	certificate=$$(docker compose exec -T step-ca sh /signbird-step-ca/issue.sh < "$$CSR"); \
	printf '%s\n' "$$certificate" > "$$OUT/certificate.pem"; \
	docker compose exec -T step-ca cat /home/step/certs/intermediate_ca.crt > "$$OUT/issuer-chain.pem"; \
	docker compose exec -T step-ca cat /home/step/certs/root_ca.crt > "$$OUT/root-ca.pem"; \
	printf 'Certificate files written to %s\n' "$$(cd "$$OUT" && pwd)"
