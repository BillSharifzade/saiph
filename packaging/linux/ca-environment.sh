# /etc/profile.d/saiph-ca.sh
# Tools that ship their own CA list ignore the system store, so point them at
# it. The system bundle already includes the company's inspection root.
for bundle in /etc/ssl/certs/ca-certificates.crt /etc/pki/tls/certs/ca-bundle.crt; do
	if [ -r "$bundle" ]; then
		export NODE_EXTRA_CA_CERTS="${NODE_EXTRA_CA_CERTS:-$bundle}"
		export REQUESTS_CA_BUNDLE="${REQUESTS_CA_BUNDLE:-$bundle}"
		export SSL_CERT_FILE="${SSL_CERT_FILE:-$bundle}"
		break
	fi
done
unset bundle
