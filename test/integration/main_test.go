//go:build integration

// SPDX-License-Identifier: Apache-2.0

// Package integration contains the containerized end-to-end tests. They need a
// Docker daemon and are guarded by the `integration` build tag.
package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcnetwork "github.com/testcontainers/testcontainers-go/network"
	tcwait "github.com/testcontainers/testcontainers-go/wait"
)

const (
	serviceImage = "ldap-auth-service:integration-test"
	ldapImage    = "ldap-auth-test:integration-test"

	ldapBaseDN          = "dc=example,dc=com"
	serviceBindDN       = "cn=svc,dc=example,dc=com"
	serviceBindPassword = "svcpassword"
	authorizationFilter = "(memberOf=cn=vpn-users,ou=groups,dc=example,dc=com)"

	// skipRealClient marks cases that need the real LDAP client, which is
	// implemented in a parallel track.
	skipRealClient = "requires the real LDAP client (parallel track)"
)

type testEnvironment struct {
	root   string
	images map[string]string
}

var testEnv testEnvironment

func TestMain(m *testing.M) {
	root, err := repoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration tests:", err)
		os.Exit(1)
	}
	images, err := readImagesEnv(filepath.Join(root, "test", "integration", "images.env"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration tests:", err)
		os.Exit(1)
	}
	testEnv = testEnvironment{root: root, images: images}
	os.Exit(m.Run())
}

// repoRoot walks up from this source file until it finds go.mod.
func repoRoot() (string, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "", errors.New("cannot locate the test source file")
	}
	dir := filepath.Dir(file)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("go.mod not found above the test directory")
		}
		dir = parent
	}
}

// readImagesEnv parses the simple KEY=VALUE lines of images.env.
func readImagesEnv(path string) (map[string]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	images := make(map[string]string)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s: malformed line %q", path, line)
		}
		images[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return images, nil
}

var (
	serviceImageOnce sync.Once
	serviceImageErr  error
	ldapImageOnce    sync.Once
	ldapImageErr     error
)

func requireServiceImage(t *testing.T) {
	t.Helper()
	serviceImageOnce.Do(func() {
		serviceImageErr = dockerBuild(serviceImage, testEnv.root, "Dockerfile", nil)
	})
	if serviceImageErr != nil {
		t.Fatalf("building the service image: %v", serviceImageErr)
	}
}

func requireLDAPImage(t *testing.T) {
	t.Helper()
	baseImage := image(t, "OPENLDAP_BASE_IMAGE")
	ldapImageOnce.Do(func() {
		ldapImageErr = dockerBuild(
			ldapImage,
			filepath.Join(testEnv.root, "test", "ldap"),
			"Dockerfile",
			map[string]string{"OPENLDAP_BASE_IMAGE": baseImage},
		)
	})
	if ldapImageErr != nil {
		t.Fatalf("building the LDAP fixture image: %v", ldapImageErr)
	}
}

// image returns a pinned image reference from images.env.
func image(t *testing.T, key string) string {
	t.Helper()
	value := testEnv.images[key]
	if value == "" {
		t.Fatalf("%s is not set in test/integration/images.env", key)
	}
	return value
}

func dockerBuild(tag, contextDir, dockerfile string, buildArgs map[string]string) error {
	args := []string{"build", "-t", tag, "-f", filepath.Join(contextDir, dockerfile)}
	for key, value := range buildArgs {
		args = append(args, "--build-arg", key+"="+value)
	}
	args = append(args, contextDir)

	cmd := exec.Command("docker", args...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w\n%s", strings.Join(cmd.Args, " "), err, output)
	}
	return nil
}

func newNetwork(t *testing.T) *testcontainers.DockerNetwork {
	t.Helper()
	nw, err := tcnetwork.New(t.Context())
	if err != nil {
		t.Fatalf("creating a Docker network: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := nw.Remove(ctx); err != nil {
			t.Logf("removing the Docker network: %v", err)
		}
	})
	return nw
}

func networkAliases(nw *testcontainers.DockerNetwork, names ...string) map[string][]string {
	return map[string][]string{nw.Name: names}
}

func startContainer(t *testing.T, request testcontainers.ContainerRequest) testcontainers.Container {
	t.Helper()
	container, err := testcontainers.GenericContainer(t.Context(), testcontainers.GenericContainerRequest{
		ContainerRequest: request,
		Started:          true,
	})
	if err != nil {
		t.Fatalf("starting container %s: %v", request.Image, err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := container.Terminate(ctx); err != nil {
			t.Logf("terminating container: %v", err)
		}
	})
	return container
}

func stopContainer(t *testing.T, container testcontainers.Container) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := container.Stop(ctx, nil); err != nil {
		t.Fatalf("stopping container: %v", err)
	}
}

// testCerts is the TLS material generated for one stack.
type testCerts struct {
	caFile      string
	wrongCAFile string
	serverCert  string
	serverKey   string
}

// newTestCerts generates a CA, a server certificate and a second, unrelated CA
// used for the negative TLS case. The files are mounted into the containers at
// test runtime so the Go test trusts exactly the CA it created.
func newTestCerts(t *testing.T) testCerts {
	t.Helper()
	dir := t.TempDir()

	caCert, caKey := newCA(t, "ldap-auth integration CA")
	wrongCACert, _ := newCA(t, "ldap-auth wrong CA")

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating the server key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generating a serial number: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "ldap"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"ldap", "openldap", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, template, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("creating the server certificate: %v", err)
	}

	certs := testCerts{
		caFile:      filepath.Join(dir, "ca.crt"),
		wrongCAFile: filepath.Join(dir, "wrong-ca.crt"),
		serverCert:  filepath.Join(dir, "server.crt"),
		serverKey:   filepath.Join(dir, "server.key"),
	}
	writePEM(t, certs.caFile, "CERTIFICATE", caCert.Raw)
	writePEM(t, certs.wrongCAFile, "CERTIFICATE", wrongCACert.Raw)
	writePEM(t, certs.serverCert, "CERTIFICATE", serverDER)
	writePEM(t, certs.serverKey, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(serverKey))
	return certs
}

func newCA(t *testing.T, commonName string) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating a CA key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("generating a serial number: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("creating a CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parsing the CA certificate: %v", err)
	}
	return cert, key
}

func writePEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("writing %s: %v", path, err)
	}
}

type ldapFixture struct {
	container testcontainers.Container
	certs     testCerts
}

// startLDAP starts the OpenLDAP fixture with a freshly generated CA and server
// certificate on a shared network under the alias "ldap".
func startLDAP(t *testing.T, nw *testcontainers.DockerNetwork) ldapFixture {
	t.Helper()
	requireLDAPImage(t)
	certs := newTestCerts(t)

	container := startContainer(t, testcontainers.ContainerRequest{
		Image:          ldapImage,
		ExposedPorts:   []string{"389/tcp", "636/tcp"},
		Networks:       []string{nw.Name},
		NetworkAliases: networkAliases(nw, "ldap", "openldap"),
		Files: []testcontainers.ContainerFile{
			{HostFilePath: certs.caFile, ContainerFilePath: "/certs/ca.crt", FileMode: 0o644},
			{HostFilePath: certs.serverCert, ContainerFilePath: "/certs/server.crt", FileMode: 0o644},
			{HostFilePath: certs.serverKey, ContainerFilePath: "/certs/server.key", FileMode: 0o600},
		},
		WaitingFor: tcwait.ForAll(
			tcwait.ForLog("slapd starting"),
			tcwait.ForListeningPort("389/tcp"),
			tcwait.ForListeningPort("636/tcp"),
		).WithDeadline(90 * time.Second),
	})
	return ldapFixture{container: container, certs: certs}
}

type authOptions struct {
	network *testcontainers.DockerNetwork
	certs   *testCerts
	env     map[string]string
}

// startAuth starts the service container. Unless overridden through env it
// points at the LDAP fixture with StartTLS and the authorization filter.
func startAuth(t *testing.T, opts authOptions) testcontainers.Container {
	t.Helper()
	requireServiceImage(t)

	env := map[string]string{
		"LISTEN_ADDR":               ":8080",
		"METRICS_ADDR":              ":9090",
		"AUTH_REALM":                "Restricted",
		"LOG_LEVEL":                 "debug",
		"LOG_FORMAT":                "json",
		"LDAP_URL":                  "ldap://ldap:389",
		"LDAP_STARTTLS":             "true",
		"LDAP_BASE_DN":              ldapBaseDN,
		"LDAP_BIND_DN":              serviceBindDN,
		"LDAP_BIND_PASSWORD":        serviceBindPassword,
		"LDAP_AUTHORIZATION_FILTER": authorizationFilter,
		"LDAP_DIAL_TIMEOUT":         "3s",
		"LDAP_REQUEST_TIMEOUT":      "5s",
	}
	files := make([]testcontainers.ContainerFile, 0, 1)
	if opts.certs != nil {
		env["LDAP_CA_FILE"] = "/certs/ca.crt"
		files = append(files, testcontainers.ContainerFile{
			HostFilePath:      opts.certs.caFile,
			ContainerFilePath: "/certs/ca.crt",
			FileMode:          0o644,
		})
	}
	for key, value := range opts.env {
		env[key] = value
	}

	return startContainer(t, testcontainers.ContainerRequest{
		Image:          serviceImage,
		ExposedPorts:   []string{"8080/tcp", "9090/tcp"},
		Env:            env,
		Networks:       []string{opts.network.Name},
		NetworkAliases: networkAliases(opts.network, "auth"),
		Files:          files,
		WaitingFor:     tcwait.ForHTTP("/healthz").WithPort("8080/tcp").WithStartupTimeout(time.Minute),
	})
}

func startWhoami(t *testing.T, nw *testcontainers.DockerNetwork) testcontainers.Container {
	t.Helper()
	return startContainer(t, testcontainers.ContainerRequest{
		Image:          image(t, "WHOAMI_IMAGE"),
		ExposedPorts:   []string{"80/tcp"},
		Networks:       []string{nw.Name},
		NetworkAliases: networkAliases(nw, "whoami"),
		WaitingFor:     tcwait.ForListeningPort("80/tcp").WithStartupTimeout(time.Minute),
	})
}

func startTraefik(t *testing.T, nw *testcontainers.DockerNetwork) testcontainers.Container {
	t.Helper()
	dynamicConfig, err := os.ReadFile(filepath.Join(testEnv.root, "test", "integration", "traefik", "dynamic.yaml"))
	if err != nil {
		t.Fatalf("reading the Traefik dynamic configuration: %v", err)
	}
	return startContainer(t, testcontainers.ContainerRequest{
		Image:          image(t, "TRAEFIK_IMAGE"),
		ExposedPorts:   []string{"80/tcp"},
		Networks:       []string{nw.Name},
		NetworkAliases: networkAliases(nw, "traefik"),
		Cmd: []string{
			"--entrypoints.web.address=:80",
			"--providers.file.directory=/etc/traefik/dynamic",
			"--providers.file.watch=true",
			"--log.level=INFO",
		},
		Files: []testcontainers.ContainerFile{{
			Reader:            bytes.NewReader(dynamicConfig),
			ContainerFilePath: "/etc/traefik/dynamic/dynamic.yaml",
			FileMode:          0o644,
		}},
		// The port opens before the file provider has loaded the router, so
		// wait until a request stops returning Traefik's default 404.
		WaitingFor: tcwait.ForHTTP("/").
			WithPort("80/tcp").
			WithStatusCodeMatcher(func(status int) bool { return status != http.StatusNotFound }).
			WithStartupTimeout(time.Minute),
	})
}

// containerAddr returns the host-mapped host:port for a container port such
// as "8080/tcp".
func containerAddr(t *testing.T, container testcontainers.Container, port string) string {
	t.Helper()
	host, err := container.Host(t.Context())
	if err != nil {
		t.Fatalf("getting the container host: %v", err)
	}
	mapped, err := container.MappedPort(t.Context(), port)
	if err != nil {
		t.Fatalf("getting the mapped port for %s: %v", port, err)
	}
	return net.JoinHostPort(host, mapped.Port())
}

// containerURL returns the host-mapped HTTP URL for a container port.
func containerURL(t *testing.T, container testcontainers.Container, port string) string {
	t.Helper()
	return "http://" + containerAddr(t, container, port)
}

func doRequest(t *testing.T, request *http.Request) *http.Response {
	t.Helper()
	resp, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", request.Method, request.URL, err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func get(t *testing.T, url string) *http.Response {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("building a request for %s: %v", url, err)
	}
	return doRequest(t, request)
}

func getWithAuthorization(t *testing.T, url, authorization string) *http.Response {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("building a request for %s: %v", url, err)
	}
	request.Header.Set("Authorization", authorization)
	return doRequest(t, request)
}

func getWithBasicAuth(t *testing.T, url, username, password string) *http.Response {
	t.Helper()
	return getWithAuthorization(t, url, basicAuthorization(username, password))
}

func basicAuthorization(username, password string) string {
	return rawBasicAuthorization(username + ":" + password)
}

// rawBasicAuthorization encodes decoded verbatim, which lets tests build
// headers without a colon or with invalid UTF-8.
func rawBasicAuthorization(decoded string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(decoded))
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("reading the response body: %v", err)
	}
	return string(body)
}

func requireStatus(t *testing.T, resp *http.Response, want int) {
	t.Helper()
	if resp.StatusCode != want {
		body := readBody(t, resp)
		t.Fatalf("status = %d (%s), want %d; body:\n%s", resp.StatusCode, resp.Status, want, body)
	}
}

// requireEventuallyStatus polls url until it returns want or the timeout
// expires.
func requireEventuallyStatus(t *testing.T, url string, want int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	last := 0
	for time.Now().Before(deadline) {
		resp := get(t, url)
		last = resp.StatusCode
		_, _ = io.Copy(io.Discard, resp.Body)
		if last == want {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("%s: last status = %d, want %d within %s", url, last, want, timeout)
}

// containerLogs returns everything the container has logged so far.
func containerLogs(t *testing.T, container testcontainers.Container) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	reader, err := container.Logs(ctx)
	if err != nil {
		t.Fatalf("reading container logs: %v", err)
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("reading container logs: %v", err)
	}
	return string(data)
}

// requireRealLDAP skips a case that depends on the real LDAP client.
func requireRealLDAP(t *testing.T) {
	t.Helper()
	t.Skip(skipRealClient)
}
