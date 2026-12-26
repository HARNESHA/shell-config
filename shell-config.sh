# CKS Practicals Lab Workbook (Book-Style)

This workbook is the hands-on companion to the chapter notes. It is written as a lab manual: each lab states why the control matters, what to configure, how to verify, and what can go wrong.

> Lab baseline: kubeadm cluster with 1 control-plane node (`cks-master`) and 1 worker (`cks-worker`), containerd runtime, Ubuntu Linux, sudo access. Run commands on the node indicated in each lab.

## Lab Index
1. [Build/verify the practice cluster](#lab-1)
2. [Use crictl for runtime-level debugging](#lab-2)
3. [Inspect control-plane PKI and static pod manifests](#lab-3)
4. [Container isolation observations (namespaces/cgroups/capabilities)](#lab-4)
5. [Default-deny ingress NetworkPolicy](#lab-5)
6. [Allow specific ingress traffic (pod + namespace selectors)](#lab-6)
7. [Default-deny egress with DNS allowance](#lab-7)
8. [Protect cloud metadata endpoint (169.254.169.254)](#lab-8)
9. [Secure Ingress with TLS](#lab-9)
10. [Secure Kubernetes Dashboard access](#lab-10)
11. [Run kube-bench and remediate a kubelet finding](#lab-11)
12. [Run kube-bench and remediate an API server/static pod finding](#lab-12)
13. [Verify platform binary checksums](#lab-13)
14. [RBAC: Role + RoleBinding + auth can-i](#lab-14)
15. [RBAC: ClusterRole/ClusterRoleBinding and troubleshooting](#lab-15)
16. [ServiceAccount token hardening](#lab-16)
17. [Restrict API access (network, anonymous auth, RBAC, admission)](#lab-17)
18. [Upgrade kubeadm cluster safely](#lab-18)
19. [Manage Secrets (create, consume, RBAC)](#lab-19)
20. [Encrypt Secrets at rest in etcd (EncryptionConfiguration)](#lab-20)
21. [Run a workload with RuntimeClass (sandbox)](#lab-21)
22. [Harden a Pod securityContext](#lab-22)
23. [Apply seccomp profiles](#lab-23)
24. [Apply AppArmor profiles](#lab-24)
25. [Pod Security Admission (namespace labels)](#lab-25)
26. [Pod-to-pod mTLS (certificate anatomy + app config)](#lab-26)
27. [OPA Gatekeeper admission policy](#lab-27)
28. [OPA Gatekeeper: require labels / allowed registries](#lab-28)
29. [ImagePolicyWebhook admission control (practical wiring)](#lab-29)
30. [Reduce image footprint (Dockerfile hardening)](#lab-30)
31. [Static analysis of manifests/Dockerfiles](#lab-31)
32. [Image vulnerability scanning with Trivy](#lab-32)
33. [Private registry access + imagePullSecrets](#lab-33)
34. [Falco runtime detection](#lab-34)
35. [Falco custom rule](#lab-35)
36. [Immutable containers (read-only root filesystem)](#lab-36)
37. [Kubernetes auditing (end-to-end)](#lab-37)
38. [Kernel/sysctl/node hardening](#lab-38)
39. [Reduce attack surface (node + workload)](#lab-39)
40. [Exam-style incident drill](#lab-40)

---

<a id="lab-1"></a>
## Lab 1 — Build/Verify the Practice Cluster

**Purpose:** CKS tasks assume a working kubeadm cluster and fast access to nodes.

**Steps (control plane):**
```bash
kubectl get nodes -o wide
kubectl get pods -A
kubectl cluster-info
sudo systemctl status kubelet --no-pager
sudo ls /etc/kubernetes/manifests
```

**Validation:** both nodes `Ready`; control-plane static pods running.

**If broken:** check `journalctl -u kubelet -n 200 --no-pager`, `sudo crictl ps -a`, and manifest YAML syntax.

**Exam note:** always confirm context and node before editing.

---

<a id="lab-2"></a>
## Lab 2 — Use crictl for Runtime-Level Debugging

**Purpose:** debug when kubectl is unavailable (common when API server is down).

**Steps (node):**
```bash
sudo crictl version
sudo crictl info | head
sudo crictl pods
sudo crictl ps -a
sudo crictl images | head
```

Inspect a control-plane container:
```bash
sudo crictl ps --name kube-apiserver
sudo crictl logs $(sudo crictl ps --name kube-apiserver -q | head -1) | tail -n 50
```

**Validation:** you can map pod -> container ID -> logs.

**Troubleshooting:** if crictl cannot connect, check `/etc/crictl.yaml` runtime endpoint (`unix:///run/containerd/containerd.sock`).

---

<a id="lab-3"></a>
## Lab 3 — Inspect Control-Plane PKI and Static Pod Manifests

**Purpose:** know where certs and component configs live; this is required for API server/kubelet/audit/encryption tasks.

**Steps:**
```bash
sudo ls -la /etc/kubernetes/manifests
sudo ls -la /etc/kubernetes/pki
sudo grep -n "image:\|--" /etc/kubernetes/manifests/kube-apiserver.yaml | head -n 40
sudo openssl x509 -in /etc/kubernetes/pki/apiserver.crt -noout -subject -issuer -dates
```

**Validation:** you can identify certs and apiserver flags.

**Practical note:** before any static pod edit, back up:
```bash
sudo cp /etc/kubernetes/manifests/kube-apiserver.yaml /root/kube-apiserver.yaml.bak.$(date +%s)
```

---

<a id="lab-4"></a>
## Lab 4 — Container Isolation Observations

**Purpose:** understand what securityContext seccomp/capabilities actually protect.

**Steps:**
```bash
kubectl run bb --image=busybox:1.36 --command -- sleep 3600
kubectl exec bb -- sh -c 'id; echo ---; ps; echo ---; ls -l /proc/1/ns'
kubectl delete pod bb --force
```

On node:
```bash
sudo crictl ps | head
```

**Observation:** containers are processes with isolated namespaces; host kernel is shared.

---

<a id="lab-5"></a>
## Lab 5 — Default-Deny Ingress NetworkPolicy

**Purpose:** stop lateral movement by denying all inbound pod traffic in a namespace.

```bash
kubectl create ns np-lab
kubectl run web --image=nginx --labels=app=web -n np-lab
kubectl expose pod web --port=80 -n np-lab
kubectl run tester --image=busybox:1.36 -n np-lab --command -- sleep 3600
kubectl exec -n np-lab tester -- wget -qO- --timeout=2 http://web
```

Apply default deny:
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: np-lab
spec:
  podSelector: {}
  policyTypes:
  - Ingress
```

```bash
kubectl apply -f default-deny-ingress.yaml
kubectl exec -n np-lab tester -- wget -qO- --timeout=2 http://web || echo "blocked as expected"
```

**Validation:** request times out/fails after policy.

**Common mistake:** CNI does not enforce NetworkPolicy.

---

<a id="lab-6"></a>
## Lab 6 — Allow Specific Ingress Traffic

**Purpose:** open only required flow.

Label tester and create allow rule:
```bash
kubectl label pod tester -n np-lab access=true --overwrite
```

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-tester-to-web
  namespace: np-lab
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          access: "true"
    ports:
    - protocol: TCP
      port: 80
```

```bash
kubectl apply -f allow.yaml
kubectl exec -n np-lab tester -- wget -qO- --timeout=2 http://web
```

Cross-namespace variant (important in exam): use `namespaceSelector` with label `kubernetes.io/metadata.name=<ns>`.

---

<a id="lab-7"></a>
## Lab 7 — Default-Deny Egress with DNS Allowance

**Purpose:** egress restrictions often break DNS; this lab shows the correct pattern.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
  namespace: np-lab
spec:
  podSelector: {}
  policyTypes:
  - Egress
```

DNS allow:
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns-egress
  namespace: np-lab
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          kubernetes.io/metadata.name: kube-system
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
```

**Test:**
```bash
kubectl exec -n np-lab tester -- nslookup kubernetes.default.svc.cluster.local || true
```

**Exam note:** if app DNS fails after egress policy, check DNS allow first.

---

<a id="lab-8"></a>
## Lab 8 — Protect Cloud Metadata Endpoint

**Purpose:** block SSRF-to-metadata attacks from pods.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-metadata
  namespace: np-lab
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - ipBlock:
        cidr: 0.0.0.0/0
        except:
        - 169.254.169.254/32
```

**Test:**
```bash
kubectl exec -n np-lab tester -- wget -qO- --timeout=2 http://169.254.169.254/ || echo "metadata blocked"
```

**Real-world note:** also enforce IMDSv2/instance role least privilege at cloud layer.

---

<a id="lab-9"></a>
## Lab 9 — Secure Ingress with TLS

**Purpose:** expose service over HTTPS.

```bash
kubectl create ns ingress-lab
kubectl create deploy web --image=nginx:1.25 -n ingress-lab
kubectl expose deploy web --port=80 -n ingress-lab
openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout tls.key -out tls.crt -subj "/CN=demo.example.com/O=demo"
kubectl -n ingress-lab create secret tls web-tls --cert=tls.crt --key=tls.key
```

Ingress:
```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web
  namespace: ingress-lab
spec:
  ingressClassName: nginx
  tls:
  - hosts:
    - demo.example.com
    secretName: web-tls
  rules:
  - host: demo.example.com
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: web
            port:
              number: 80
```

**Validation:**
```bash
kubectl -n ingress-lab describe ingress web
curl -kI -H "Host: demo.example.com" https://<INGRESS_IP>/
```

**Mistakes:** secret in wrong namespace, host mismatch, missing ingressClass.

---

<a id="lab-10"></a>
## Lab 10 — Secure Kubernetes Dashboard Access

**Purpose:** avoid exposed/admin dashboard.

**Checks:**
```bash
kubectl get svc,deploy,sa -A | grep -i dashboard || true
kubectl get clusterrolebinding | grep -i dashboard || true
```

**Safe access pattern:**
```bash
kubectl -n kubernetes-dashboard port-forward svc/kubernetes-dashboard 8443:443
```

**Hardening actions:**
- Service type ClusterIP, not public LoadBalancer/NodePort.
- No `cluster-admin` binding for dashboard SA.
- Use read-only RBAC where needed.

**Validation:**
```bash
kubectl auth can-i delete pods --as=system:serviceaccount:kubernetes-dashboard:dashboard-readonly -A
```

---

<a id="lab-11"></a>
## Lab 11 — kube-bench + Remediate Kubelet Finding

**Purpose:** detect and fix CIS findings.

Run:
```bash
sudo kube-bench run --targets=node
sudo kube-bench run --targets=master
```

Example fix (kubelet): edit `/var/lib/kubelet/config.yaml`:
```yaml
authentication:
  anonymous:
    enabled: false
authorization:
  mode: Webhook
```
Restart:
```bash
sudo systemctl daemon-reload
sudo systemctl restart kubelet
sudo systemctl status kubelet --no-pager
```

**Recheck:** rerun kube-bench and confirm PASS.

**Caution:** wrong kubelet config can make node NotReady.

---

<a id="lab-12"></a>
## Lab 12 — kube-bench + Remediate API Server Finding

**Purpose:** safely modify control-plane static pod manifest.

Example (profiling flag): backup then edit `/etc/kubernetes/manifests/kube-apiserver.yaml`.
```bash
sudo cp /etc/kubernetes/manifests/kube-apiserver.yaml /root/apiserver.yaml.bak
sudo vi /etc/kubernetes/manifests/kube-apiserver.yaml
# ensure:
# - --profiling=false
```

Wait for restart:
```bash
kubectl -n kube-system get pods | grep kube-apiserver
```

**If apiserver breaks:**
```bash
sudo crictl ps -a | grep kube-apiserver
sudo crictl logs <container-id> | tail -n 80
sudo cp /root/apiserver.yaml.bak /etc/kubernetes/manifests/kube-apiserver.yaml
```

---

<a id="lab-13"></a>
## Lab 13 — Verify Platform Binary Checksums

**Purpose:** prevent tampered binaries.

```bash
VERSION=v1.30.0
curl -LO https://dl.k8s.io/release/${VERSION}/bin/linux/amd64/kubectl
curl -LO https://dl.k8s.io/release/${VERSION}/bin/linux/amd64/kubectl.sha256
echo "$(cat kubectl.sha256)  kubectl" | sha256sum --check
```

Expected: `kubectl: OK`.

Also useful:
```bash
sha512sum kubeadm
# compare with official .sha512 value
```

**Exam note:** version/arch must match exactly.

---

<a id="lab-14"></a>
## Lab 14 — RBAC Role + RoleBinding

**Purpose:** least-privilege namespaced access.

```bash
kubectl create ns rbac-lab
kubectl create sa app -n rbac-lab
kubectl create role pod-reader --verb=get,list,watch --resource=pods -n rbac-lab
kubectl create rolebinding pod-reader --role=pod-reader --serviceaccount=rbac-lab:app -n rbac-lab
kubectl auth can-i list pods -n rbac-lab --as=system:serviceaccount:rbac-lab:app
kubectl auth can-i delete pods -n rbac-lab --as=system:serviceaccount:rbac-lab:app
```

**Expected:** list = yes, delete = no.

---

<a id="lab-15"></a>
## Lab 15 — RBAC Troubleshooting

**Purpose:** diagnose why access is denied/allowed.

```bash
kubectl auth can-i --list --as=system:serviceaccount:rbac-lab:app -n rbac-lab
kubectl get role,rolebinding -n rbac-lab
kubectl describe role pod-reader -n rbac-lab
kubectl describe rolebinding pod-reader -n rbac-lab
kubectl get clusterrolebinding | grep app || true
```

**Common issue:** bound wrong SA namespace/name, wrong apiGroup for deployments (`apps`).

---

<a id="lab-16"></a>
## Lab 16 — ServiceAccount Token Hardening

**Purpose:** avoid unnecessary token exposure.

Check default mount:
```bash
kubectl run satest --image=busybox:1.36 --command -- sleep 3600
kubectl exec satest -- ls /var/run/secrets/kubernetes.io/serviceaccount/
```

Disable automount (pod level):
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: no-sa-token
spec:
  automountServiceAccountToken: false
  containers:
  - name: app
    image: busybox:1.36
    command: ["sleep","3600"]
```

Disable at SA level:
```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: app-no-token
  namespace: default
automountServiceAccountToken: false
```

**Validation:** token path absent.

---

<a id="lab-17"></a>
## Lab 17 — Restrict API Access

**Purpose:** reduce control-plane attack surface.

Checks:
```bash
sudo grep -n "anonymous-auth\|authorization-mode\|enable-admission-plugins\|insecure-port" /etc/kubernetes/manifests/kube-apiserver.yaml
kubectl -n kube-system get pod kube-apiserver-* -o wide
```

Practical controls:
- restrict 6443 by firewall/SG
- RBAC least privilege
- disable anonymous auth where appropriate
- enable NodeRestriction/PodSecurity/ImagePolicyWebhook as required
- protect kubeconfigs/certs

Anonymous test (expect unauthorized/forbidden when hardened):
```bash
curl -k https://<API_SERVER_IP>:6443/api
```

**Mistake:** don't edit auth flags blindly on production-like exam cluster without backup.

---

<a id="lab-18"></a>
## Lab 18 — Upgrade kubeadm Cluster Safely

**Purpose:** patch vulnerabilities.

Control plane:
```bash
sudo apt-mark unhold kubeadm
sudo apt-get update && sudo apt-get install -y kubeadm=1.30.1-1.1
sudo apt-mark hold kubeadm
sudo kubeadm upgrade plan
sudo kubeadm upgrade apply v1.30.1
sudo apt-mark unhold kubelet kubectl
sudo apt-get install -y kubelet=1.30.1-1.1 kubectl=1.30.1-1.1
sudo apt-mark hold kubelet kubectl
sudo systemctl daemon-reload && sudo systemctl restart kubelet
```

Worker:
```bash
kubectl drain cks-worker --ignore-daemonsets --delete-emptydir-data
# on worker: upgrade kubeadm/kubelet/kubectl, kubeadm upgrade node, restart kubelet
kubectl uncordon cks-worker
```

**Validation:** `kubectl get nodes` shows new version.

---

<a id="lab-19"></a>
## Lab 19 — Manage Secrets (Create, Consume, Restrict)

Create:
```bash
kubectl create ns sec-lab
kubectl -n sec-lab create secret generic db --from-literal=user=app --from-literal=pass='P@ss!'
```

Mount as volume:
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: secret-vol
  namespace: sec-lab
spec:
  containers:
  - name: app
    image: busybox:1.36
    command: ["sh","-c","sleep 3600"]
    volumeMounts:
    - name: s
      mountPath: /etc/secret
      readOnly: true
  volumes:
  - name: s
    secret:
      secretName: db
```

RBAC check:
```bash
kubectl auth can-i get secrets -n sec-lab --as=system:serviceaccount:sec-lab:default
```

**Note:** base64 != encryption.

<a id="lab-20"></a>
## Lab 20 — Encrypt Kubernetes Secrets at Rest (etcd EncryptionConfiguration)

**Purpose:** by default Secrets are only base64-encoded in etcd. Encryption at rest protects secrets if etcd data is stolen from disk/backup.

**When this appears in exam:** “Configure encryption at rest for Secrets…” or “ensure newly created secrets are encrypted”.

### Scenario
A backup of etcd is leaked. Without encryption, attacker decodes secrets instantly. With encryption provider configured, etcd stores encrypted blobs.

### Step 1 — Prepare encryption config directory (control plane)
```bash
sudo mkdir -p /etc/kubernetes/enc
sudo chmod 700 /etc/kubernetes/enc
```

### Step 2 — Generate encryption key
```bash
head -c 32 /dev/urandom | base64
```
Copy the output (example: `q9fJ...==`).

### Step 3 — Create EncryptionConfiguration
`/etc/kubernetes/enc/enc.yaml`:
```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
  - resources:
      - secrets
    providers:
      - aescbc:
          keys:
            - name: key1
              secret: <BASE64_32_BYTE_KEY>
      - identity: {}
```

**Why `identity: {}` is last:** existing unencrypted secrets can still be read; new writes use first provider (`aescbc`). If you put identity first, no encryption happens.

### Step 4 — Mount config into kube-apiserver static pod
Edit `/etc/kubernetes/manifests/kube-apiserver.yaml`.

Add volume mount:
```yaml
    volumeMounts:
    - name: enc
      mountPath: /etc/kubernetes/enc
      readOnly: true
```

Add volume:
```yaml
  volumes:
  - name: enc
    hostPath:
      path: /etc/kubernetes/enc
      type: DirectoryOrCreate
```

Add apiserver flag:
```yaml
    - --encryption-provider-config=/etc/kubernetes/enc/enc.yaml
```

**Backup before edit:**
```bash
sudo cp /etc/kubernetes/manifests/kube-apiserver.yaml /root/kube-apiserver.yaml.bak
```

### Step 5 — Wait for kube-apiserver restart
```bash
kubectl -n kube-system get pods | grep kube-apiserver
# if kubectl fails briefly, use:
sudo crictl ps | grep kube-apiserver
```

### Step 6 — Create a NEW secret (important)
Only secrets written after config takes effect are guaranteed encrypted.
```bash
kubectl create secret generic enc-test --from-literal=foo=bar
```

### Step 7 — Verify in etcd
Install/use etcdctl (if needed) and read raw key:
```bash
sudo ETCDCTL_API=3 etcdctl \
  --cacert=/etc/kubernetes/pki/etcd/ca.crt \
  --cert=/etc/kubernetes/pki/etcd/server.crt \
  --key=/etc/kubernetes/pki/etcd/server.key \
  get /registry/secrets/default/enc-test | hexdump -C | head
```

Expected: output contains `k8s:enc:aescbc:v1:key1` (or encrypted blob), not plaintext `foo`/`bar`.

### Step 8 — Re-encrypt existing secrets
```bash
kubectl get secrets -A -o json | kubectl replace -f -
```

### Troubleshooting
- API server crashloop: bad YAML path/mount/flag. Check `sudo crictl logs <apiserver-container>`.
- `etcdctl` missing: download matching etcd release or use etcd pod.
- Secret still plaintext: old secret not rewritten; run replace command.

### Exam caution
A wrong apiserver manifest can break the whole cluster. Always backup manifest and keep a second SSH terminal open.

---

<a id="lab-21"></a>
## Lab 21 — RuntimeClass / Sandbox Runtime

**Purpose:** run untrusted workloads in sandbox runtime (gVisor/Kata).

### Check existing RuntimeClasses
```bash
kubectl get runtimeclass
```

### Create RuntimeClass
```yaml
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata:
  name: gvisor
handler: runsc
```
```bash
kubectl apply -f runtimeclass.yaml
```

### Pod using RuntimeClass
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: sandboxed
spec:
  runtimeClassName: gvisor
  containers:
  - name: app
    image: busybox:1.36
    command: ["sh","-c","sleep 3600"]
```

### Verify
```bash
kubectl get pod sandboxed -o jsonpath='{.spec.runtimeClassName}{"\n"}'
kubectl describe pod sandboxed | grep -i runtime
```

### If pod fails
- handler not configured in containerd (`/etc/containerd/config.toml`)
- runtime not installed on node
- node selector needed

**Real-world use:** CI jobs, user uploads parsing, multi-tenant workloads.

---

<a id="lab-22"></a>
## Lab 22 — Harden Pod securityContext (Complete)

**Purpose:** apply least privilege at container level.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: hardened
  namespace: default
spec:
  automountServiceAccountToken: false
  securityContext:
    seccompProfile:
      type: RuntimeDefault
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
  containers:
  - name: app
    image: busybox:1.36
    command: ["sh","-c","sleep 3600"]
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      privileged: false
      capabilities:
        drop: ["ALL"]
    volumeMounts:
    - name: tmp
      mountPath: /tmp
  volumes:
  - name: tmp
    emptyDir: {}
```

### Verify
```bash
kubectl apply -f hardened.yaml
kubectl exec hardened -- id
kubectl exec hardened -- touch /file || echo "read-only rootfs works"
kubectl exec hardened -- touch /tmp/ok && echo "tmp writable"
```

### Common fixes
- App needs writes: mount `emptyDir` for `/tmp`, `/var/run`, `/var/cache`.
- Image runs as root: set `runAsUser` to non-root or use non-root image.
- Need port 80 binding as non-root: use higher port or `NET_BIND_SERVICE` (prefer higher port).

---

<a id="lab-23"></a>
## Lab 23 — Seccomp (RuntimeDefault + Localhost)

**Purpose:** restrict syscalls.

### A) RuntimeDefault
Use in pod:
```yaml
securityContext:
  seccompProfile:
    type: RuntimeDefault
```

### B) Localhost profile (real practical)
Create profile on the node that will run pod:
```bash
sudo mkdir -p /var/lib/kubelet/seccomp/profiles
sudo tee /var/lib/kubelet/seccomp/profiles/audit.json >/dev/null <<'JSON'
{
  "defaultAction": "SCMP_ACT_LOG"
}
JSON
```

Pod:
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: seccomp-local
spec:
  nodeName: cks-worker   # ensure profile exists on this node
  securityContext:
    seccompProfile:
      type: Localhost
      localhostProfile: profiles/audit.json
  containers:
  - name: app
    image: busybox:1.36
    command: ["sh","-c","sleep 3600"]
```

### Verify
```bash
kubectl get pod seccomp-local -o jsonpath='{.spec.securityContext.seccompProfile}{"\n"}'
```

### Notes
- Path is relative to `/var/lib/kubelet/seccomp/`.
- `Unconfined` is insecure (disables seccomp).
- `RuntimeDefault` is usually the exam-safe baseline.

---

<a id="lab-24"></a>
## Lab 24 — AppArmor

**Purpose:** confine container file/process actions.

### Check AppArmor on node
```bash
sudo aa-status
sudo systemctl status apparmor --no-pager
```

### Use existing runtime/default profile (safe)
Pod (modern field):
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: apparmor-demo
spec:
  containers:
  - name: app
    image: busybox:1.36
    command: ["sh","-c","sleep 3600"]
    securityContext:
      appArmorProfile:
        type: RuntimeDefault
```

### Custom profile practical (node)
Create a simple deny-write profile `/etc/apparmor.d/deny-write`:
```text
#include <tunables/global>
profile k8s-deny-write flags=(attach_disconnected) {
  #include <abstractions/base>
  file,
  deny /** w,
}
```

Load it:
```bash
sudo apparmor_parser -r /etc/apparmor.d/deny-write
sudo aa-status | grep deny-write
```

Use in pod (annotation style, common in labs):
```yaml
metadata:
  annotations:
    container.apparmor.security.beta.kubernetes.io/app: localhost/k8s-deny-write
```

### Verify
```bash
kubectl exec apparmor-demo -- sh -c 'echo test > /tmp/x'   # depends on profile
kubectl describe pod apparmor-demo | grep -i apparmor
```

**Troubleshooting:** profile must be loaded on the node where pod runs.

---

<a id="lab-25"></a>
## Lab 25 — Pod Security Admission (PSA)

**Purpose:** enforce Pod Security Standards at namespace level.

```bash
kubectl create ns psa-lab
kubectl label ns psa-lab \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/warn=restricted \
  pod-security.kubernetes.io/audit=restricted --overwrite
```

Test rejection:
```bash
kubectl -n psa-lab run bad --image=nginx --privileged
```

Test compliant pod (use hardened manifest from Lab 22, adjust namespace/image as needed).

**Verify labels:**
```bash
kubectl get ns psa-lab --show-labels
```

**Exam note:** PSA is built-in (replacement direction after PSP removal). Know enforce/warn/audit modes.

---

<a id="lab-26"></a>
## Lab 26 — Pod-to-Pod mTLS (Certificate Anatomy)

**Purpose:** understand mutual authentication and encryption.

### Create certs
```bash
mkdir -p /tmp/mtls && cd /tmp/mtls
openssl genrsa -out ca.key 2048
openssl req -x509 -new -nodes -key ca.key -sha256 -days 365 -out ca.crt -subj "/CN=cks-ca"

openssl genrsa -out server.key 2048
openssl req -new -key server.key -out server.csr -subj "/CN=server"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 365 -sha256

openssl genrsa -out client.key 2048
openssl req -new -key client.key -out client.csr -subj "/CN=client"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 365 -sha256
```

### Store as Secrets
```bash
kubectl create ns mtls
kubectl -n mtls create secret generic server-certs --from-file=ca.crt --from-file=server.crt --from-file=server.key
kubectl -n mtls create secret generic client-certs --from-file=ca.crt --from-file=client.crt --from-file=client.key
```

### Verify cert chain
```bash
openssl verify -CAfile ca.crt server.crt
openssl verify -CAfile ca.crt client.crt
```

### Practical meaning
- Server trusts CA and requests client cert.
- Client trusts CA and presents its cert.
- If cert invalid/missing/wrong CA -> connection denied.

In production/mesh, cert rotation and identity (SPIFFE/SAN) are automated (Istio/Linkerd).


<a id="lab-27"></a>
## Lab 27 — OPA Gatekeeper: Deny Privileged Pods

**Purpose:** enforce custom policy at admission time.

### Install Gatekeeper (lab)
```bash
kubectl apply -f https://raw.githubusercontent.com/open-policy-agent/gatekeeper/master/deploy/gatekeeper.yaml
kubectl -n gatekeeper-system get pods
```

### ConstraintTemplate
```yaml
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8sdenyprivileged
spec:
  crd:
    spec:
      names:
        kind: K8sDenyPrivileged
  targets:
  - target: admission.k8s.gatekeeper.sh
    rego: |
      package k8sdenyprivileged
      violation[{"msg": msg}] {
        c := input.review.object.spec.containers[_]
        c.securityContext.privileged == true
        msg := sprintf("privileged container is not allowed: %v", [c.name])
      }
```

### Constraint
```yaml
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sDenyPrivileged
metadata:
  name: deny-privileged
spec:
  match:
    kinds:
    - apiGroups: [""]
      kinds: ["Pod"]
```

### Test
```bash
kubectl apply -f template.yaml
kubectl apply -f constraint.yaml
kubectl get constraints
# should be denied
kubectl run bad --image=nginx --privileged=true
# should pass
kubectl run ok --image=nginx
```

**Troubleshooting:** template/constraint CRDs need time; check `kubectl get crd | grep gatekeeper`.

---

<a id="lab-28"></a>
## Lab 28 — OPA Gatekeeper: Require Labels / Allowed Registries

**Purpose:** common exam patterns.

### Require label (example)
Rego condition checks missing key:
```rego
violation[{"msg": msg}] {
  not input.review.object.metadata.labels.owner
  msg := "label 'owner' is required"
}
```

### Allowed registries (image policy)
```rego
violation[{"msg": msg}] {
  c := input.review.object.spec.containers[_]
  not startswith(c.image, "gcr.io/myorg/")
  not startswith(c.image, "docker.io/library/")
  msg := sprintf("image not from approved registry: %v", [c.image])
}
```

### Test cases
```bash
kubectl run bad --image=quay.io/bitnami/nginx
kubectl run good --image=docker.io/library/nginx:1.25
```

**Real-world:** enforce approved registries, signed images, no-latest tags.

---

<a id="lab-29"></a>
## Lab 29 — ImagePolicyWebhook (Admission Control) — Practical Wiring

**Purpose:** understand external image admission decision. (Full setup is environment-specific; exam expects config understanding.)

### Flow
API server -> ImagePolicyWebhook admission plugin -> webhook server -> allow/deny.

### API server flags
```yaml
- --enable-admission-plugins=NodeRestriction,ImagePolicyWebhook
- --admission-control-config-file=/etc/kubernetes/admission/admission-config.yaml
```

### Admission config (`/etc/kubernetes/admission/admission-config.yaml`)
```yaml
apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: ImagePolicyWebhook
  configuration:
    imagePolicy:
      kubeConfigFile: /etc/kubernetes/admission/webhook-kubeconfig.yaml
      allowTTL: 50
      denyTTL: 50
      retryBackoff: 500
      defaultAllow: false
```

### Webhook kubeconfig (points to webhook server)
```yaml
apiVersion: v1
kind: Config
clusters:
- name: imagepolicy
  cluster:
    server: https://image-bouncer-webhook.default.svc:1323/image_policy
    certificate-authority: /etc/kubernetes/admission/ca.crt
users:
- name: api-server
  user:
    client-certificate: /etc/kubernetes/admission/apiserver.crt
    client-key: /etc/kubernetes/admission/apiserver.key
contexts:
- name: imagepolicy
  context:
    cluster: imagepolicy
    user: api-server
current-context: imagepolicy
```

### Mount files into apiserver static pod
Add hostPath volume + volumeMount for `/etc/kubernetes/admission`.

### Verify
```bash
kubectl run test --image=nginx
# denied/allowed based on webhook policy
```

**Caution:** `defaultAllow: false` means webhook outage can block image pulls/admissions; understand fail-open/closed risk.

---

<a id="lab-30"></a>
## Lab 30 — Reduce Image Footprint (Dockerfile Hardening)

**Purpose:** smaller image = fewer CVEs and fewer attacker tools.

### Bad Dockerfile
```dockerfile
FROM ubuntu:latest
RUN apt-get update && apt-get install -y curl vim net-tools
COPY . /app
WORKDIR /app
CMD ["sh","-c","python3 app.py"]
```

### Improved (multi-stage)
```dockerfile
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o app

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /
COPY --from=build /src/app /app
USER nonroot:nonroot
ENTRYPOINT ["/app"]
```

### Build & inspect
```bash
docker build -t myapp:1.0 .
docker images myapp:1.0
docker history myapp:1.0
docker run --rm myapp:1.0
```

### Checks
- no latest tag
- no shell/tools in final image (distroless)
- runs as non-root
- only app binary copied

---

<a id="lab-31"></a>
## Lab 31 — Static Analysis (Dockerfile/Manifests)

**Purpose:** catch insecure config before deploy.

### Dockerfile lint (hadolint)
```bash
hadolint Dockerfile
```

### Kubernetes manifest scan (kubesec/conftest/trivy config)
```bash
trivy config ./k8s
kubesec scan pod.yaml
```

### Manual checklist
- no `privileged: true`
- no `hostNetwork/hostPID/hostPath` unless required
- resource limits set
- runAsNonRoot / drop capabilities
- no `:latest`
- secrets not hardcoded

### Example failing pod to fix
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: bad
spec:
  containers:
  - name: app
    image: nginx:latest
    securityContext:
      privileged: true
```

**Fix:** pin image, remove privileged, add full securityContext.

---

<a id="lab-32"></a>
## Lab 32 — Image Vulnerability Scanning with Trivy

**Purpose:** find CVEs in images.

### Scan image
```bash
trivy image nginx:1.25
trivy image --severity HIGH,CRITICAL nginx:1.25
trivy image --severity HIGH,CRITICAL --ignore-unfixed nginx:1.25
```

### Save report
```bash
trivy image -f json -o nginx-report.json nginx:1.25
trivy image -f table -o nginx-report.txt --severity HIGH,CRITICAL nginx:1.25
```

### Scan image tar / local artifact
```bash
docker save nginx:1.25 -o nginx.tar
trivy image --input nginx.tar
```

### Practical response
- update base image/tag
- rebuild
- rescan
- block deployment if HIGH/CRITICAL (policy gate)

**Exam note:** know command syntax and severity flags.

---

<a id="lab-33"></a>
## Lab 33 — Private Registry + imagePullSecrets

**Purpose:** pull from trusted private registry.

```bash
kubectl create secret docker-registry regcred \
  --docker-server=registry.example.com \
  --docker-username=user \
  --docker-password='pass' \
  --docker-email=user@example.com
```

Pod:
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: private-app
spec:
  imagePullSecrets:
  - name: regcred
  containers:
  - name: app
    image: registry.example.com/team/app:1.2.3
```

Or attach to ServiceAccount:
```bash
kubectl patch serviceaccount default -p '{"imagePullSecrets":[{"name":"regcred"}]}'
```

**Verify:** pod pulls image; no `ImagePullBackOff`.

---

<a id="lab-34"></a>
## Lab 34 — Falco Runtime Detection

**Purpose:** detect suspicious runtime behavior.

### Check Falco
```bash
sudo systemctl status falco --no-pager
sudo journalctl -u falco -n 50 --no-pager
```

### Trigger detections
```bash
kubectl run falco-test --image=nginx --command -- sleep 3600
kubectl exec -it falco-test -- bash
# inside container:
cat /etc/shadow
```

### Observe alert
```bash
sudo journalctl -u falco -f
# or check configured output file
```

Look for fields: rule, priority, pod/container, command, user.

---

<a id="lab-35"></a>
## Lab 35 — Falco Custom Rule

**Purpose:** write/modify rule for exam-style task.

Edit `/etc/falco/falco_rules.local.yaml`:
```yaml
- rule: Shell in container
  desc: Detect shell opened in container
  condition: container.id != host and proc.name = bash
  output: "ALERT shell in container (user=%user.name pod=%k8s.pod.name container=%container.name cmd=%proc.cmdline)"
  priority: WARNING
  tags: [container, shell]
```

Restart:
```bash
sudo systemctl restart falco
```

Test:
```bash
kubectl exec -it falco-test -- bash -c 'echo hello'
```

**Validation:** alert appears with custom output.

**Tips:** keep YAML valid; use existing macros/lists where possible; test after restart.

---

<a id="lab-36"></a>
## Lab 36 — Immutable Containers (Read-Only Root FS)

**Purpose:** prevent runtime modification/persistence.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: immutable
spec:
  containers:
  - name: app
    image: busybox:1.36
    command: ["sh","-c","sleep 3600"]
    securityContext:
      readOnlyRootFilesystem: true
      allowPrivilegeEscalation: false
      capabilities:
        drop: ["ALL"]
    volumeMounts:
    - name: tmp
      mountPath: /tmp
  volumes:
  - name: tmp
    emptyDir: {}
```

### Test
```bash
kubectl exec immutable -- touch /tmp/ok
kubectl exec immutable -- touch /etc/hacked || echo "blocked"
```

**Real-world:** attackers can't drop binaries/persist easily.

---

<a id="lab-37"></a>
## Lab 37 — Kubernetes Auditing (End-to-End)

**Purpose:** record API activity for detection/forensics.

### Step 1: Create audit policy
`/etc/kubernetes/audit/policy.yaml`:
```yaml
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages:
- RequestReceived
rules:
- level: None
  resources:
  - group: ""
    resources: ["events"]
- level: Metadata
  resources:
  - group: ""
    resources: ["secrets","configmaps"]
- level: RequestResponse
  resources:
  - group: ""
    resources: ["pods"]
  verbs: ["create","delete","patch","update"]
- level: RequestResponse
  resources:
  - group: ""
    resources: ["pods/exec","pods/attach","pods/portforward"]
- level: Metadata
  omitStages:
  - RequestReceived
```

### Step 2: Prepare log path
```bash
sudo mkdir -p /etc/kubernetes/audit /var/log/kubernetes/audit
```

### Step 3: Edit kube-apiserver manifest
Add flags:
```yaml
- --audit-policy-file=/etc/kubernetes/audit/policy.yaml
- --audit-log-path=/var/log/kubernetes/audit/audit.log
- --audit-log-maxage=30
- --audit-log-maxbackup=10
- --audit-log-maxsize=100
```

Add volumeMounts:
```yaml
- name: audit-policy
  mountPath: /etc/kubernetes/audit/policy.yaml
  readOnly: true
- name: audit-log
  mountPath: /var/log/kubernetes/audit
  readOnly: false
```

Add volumes:
```yaml
- name: audit-policy
  hostPath:
    path: /etc/kubernetes/audit/policy.yaml
    type: File
- name: audit-log
  hostPath:
    path: /var/log/kubernetes/audit
    type: DirectoryOrCreate
```

### Step 4: Verify
```bash
sudo tail -f /var/log/kubernetes/audit/audit.log
kubectl get secrets -A >/dev/null
sudo grep '"resource":"secrets"' /var/log/kubernetes/audit/audit.log | tail -n 2
```

**Caution:** log RequestResponse for secrets can leak secret data into logs; use Metadata for secrets.

---

<a id="lab-38"></a>
## Lab 38 — Kernel/Sysctl/Node Hardening

**Purpose:** harden node OS.

### Sysctl checks
```bash
sysctl kernel.randomize_va_space
sysctl net.ipv4.ip_forward
sysctl net.ipv4.conf.all.accept_redirects
```

Set safe values (example):
```bash
sudo tee /etc/sysctl.d/99-cks-hardening.conf >/dev/null <<'CONF'
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
kernel.kptr_restrict = 1
CONF
sudo sysctl --system
```

### Disable unused services
```bash
sudo systemctl list-units --type=service --state=running
sudo systemctl disable --now avahi-daemon 2>/dev/null || true
```

### Close/inspect ports
```bash
sudo ss -lntup
```

**Do not break Kubernetes:** don't disable containerd/kubelet or block required ports.

---

<a id="lab-39"></a>
## Lab 39 — Reduce Attack Surface (Node + Workload)

**Purpose:** remove unnecessary exposure.

### Node
```bash
# remove unnecessary package (example)
sudo apt-get purge -y telnet
# find SUID files
sudo find / -perm -4000 -type f 2>/dev/null | head
# check sudoers
sudo grep -R "NOPASSWD" /etc/sudoers /etc/sudoers.d 2>/dev/null
```

### Kubernetes
```bash
kubectl get pods -A -o wide | grep -i dashboard || true
kubectl get svc -A --field-selector spec.type=NodePort
kubectl get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.spec.hostNetwork}{"\n"}{end}' | head
```

### Workload hardening checklist
- minimal image, pinned tag/digest
- no root, no privileged
- read-only rootfs
- drop all caps
- no hostPath/hostNetwork unless required
- no automounted SA token

---

<a id="lab-40"></a>
## Lab 40 — Exam-Style Incident Drill

**Scenario:** "A pod was compromised in namespace `payments`. Secure it quickly."

### Given bad pod
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: payments-api
  namespace: payments
spec:
  containers:
  - name: api
    image: nginx:latest
    securityContext:
      privileged: true
    env:
    - name: DB_PASSWORD
      value: plaintext
```

### Tasks (do in order)
1. [Replace `latest` with fixed version and scan image.](#lab-1)
2. [Remove privileged; set non-root, drop caps, read-only FS.](#lab-2)
3. [Move plaintext env secret to Kubernetes Secret (mounted).](#lab-3)
4. [Disable SA token automount if not needed.](#lab-4)
5. [Add default-deny NetworkPolicy + allow only required traffic/DNS.](#lab-5)
6. [Add audit rule/Falco alert for shell exec.](#lab-6)

### Verification commands
```bash
kubectl -n payments get pod payments-api -o yaml | grep -E 'privileged|readOnlyRootFilesystem|runAsNonRoot|automountServiceAccountToken'
kubectl -n payments get netpol
trivy image --severity HIGH,CRITICAL nginx:1.25
kubectl auth can-i list secrets --as=system:serviceaccount:payments:default -n payments
```

This drill combines most CKS domains and is the right final practice format.
