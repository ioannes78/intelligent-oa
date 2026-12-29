#!/usr/bin/env bash
# Stage 02-C managed-host Maven wrapper. Uses only the existing host proxy and CA bundle.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
TOOLS=${STAGE02C_TOOLS:-"$ROOT/../oa-stage02c-tools/install"}
export JAVA_HOME="$TOOLS/amazon-corretto-21.0.13.1.2-linux-x64"
export PATH="$JAVA_HOME/bin:$TOOLS/apache-maven-3.10.3/bin:$PATH"
[[ -x "$JAVA_HOME/bin/javac" && -x "$TOOLS/apache-maven-3.10.3/bin/mvn" ]]
[[ -r "$SSL_CERT_FILE" ]]
TMP=$(mktemp -d "$TOOLS/maven-session.XXXXXXXX"); trap 'rm -rf -- "$TMP"' EXIT
cat > "$TMP/BuildTrustStore.java" <<'JAVA'
import java.nio.file.*; import java.security.*; import java.security.cert.*; import java.io.*;
class BuildTrustStore { public static void main(String[] a) throws Exception { var store=KeyStore.getInstance("PKCS12"); store.load(null,null); var factory=CertificateFactory.getInstance("X.509"); try(var in=Files.newInputStream(Path.of(a[0]))) { int n=0; for(var c:factory.generateCertificates(in)) store.setCertificateEntry("host-ca-"+(++n),c); if(n==0)throw new SecurityException("no host CA certificates"); } try(var out=Files.newOutputStream(Path.of(a[1]))) { store.store(out,"changeit".toCharArray()); } } }
JAVA
java "$TMP/BuildTrustStore.java" "$SSL_CERT_FILE" "$TMP/trust.p12"
export MAVEN_OPTS="-Djavax.net.ssl.trustStore=$TMP/trust.p12 -Djavax.net.ssl.trustStorePassword=changeit"
python3 - "$TMP/settings.xml" <<'PY'
import os,sys,urllib.parse,xml.etree.ElementTree as E
p=urllib.parse.urlsplit(os.environ.get('HTTPS_PROXY') or os.environ.get('https_proxy') or ''); assert p.scheme=='http' and p.hostname and p.port and not p.username and not p.password
root=E.Element('settings'); mirrors=E.SubElement(root,'mirrors'); m=E.SubElement(mirrors,'mirror')
for k,v in [('id','stage02c-central-only'),('mirrorOf','*'),('url','https://repo.maven.apache.org/maven2/')]: E.SubElement(m,k).text=v
proxies=E.SubElement(root,'proxies'); proxy=E.SubElement(proxies,'proxy')
for k,v in [('id','host-provided-proxy'),('active','true'),('protocol','http'),('host',p.hostname),('port',str(p.port)),('nonProxyHosts','localhost|127.0.0.1')]: E.SubElement(proxy,k).text=v
E.ElementTree(root).write(sys.argv[1],encoding='utf-8',xml_declaration=True)
PY
mvn -B -ntp -s "$TMP/settings.xml" -Dmaven.repo.local="$TOOLS/m2-repository" -Dmaven.resolver.transport=wagon -Dmaven.wagon.http.retryHandler.count=1 -Dmaven.wagon.rto=25000 "$@"
