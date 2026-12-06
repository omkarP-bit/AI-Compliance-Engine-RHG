import pytest

from ace.engine.artifact_codec import (
    ArtifactDecodeError,
    decode_artifact,
    decode_content,
    encode_content,
)
from ace.parsers.docker_compose import DockerComposeParser
from ace.parsers.dockerfile import DockerfileParser
from ace.parsers.github_actions import GitHubActionsParser
from ace.parsers.helm import HelmParser
from ace.parsers.kubernetes import KubernetesParser
from ace.parsers.terraform import TerraformParser

PRIVILEGED_DEPLOYMENT = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: test-app
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: true
            runAsUser: 0
"""

WRITE_ALL_WORKFLOW = """
name: Deploy
on: [push]
permissions: write-all
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-org/risky-action@v2.1.0
        with:
          token: ${{ secrets.GITHUB_TOKEN }}
"""

INJECTION_WORKFLOW = """
name: Comment handler
on:
  issue_comment:
    types: [created]
jobs:
  handle:
    runs-on: ubuntu-latest
    steps:
      - name: Echo comment
        run: echo "${{ github.event.comment.body }}"
"""

SAFE_WORKFLOW = """
name: CI
on: [push]
permissions:
  contents: read
  checks: write
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: actions/setup-python@0a5c61591373683505ea898e09a3ea4f39ef2b9f
"""

PULL_REQUEST_TARGET_WORKFLOW = """
name: PR Labeler
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: read
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/labeler@v4
"""

SAFE_DEPLOYMENT = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: safe-app
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.25
          securityContext:
            privileged: false
            runAsNonRoot: true
            runAsUser: 1000
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
"""


class TestGitHubActionsParser:
    def setup_method(self):
        self.parser = GitHubActionsParser()

    def test_supports_workflow_path(self):
        assert self.parser.supports(".github/workflows/deploy.yml") is True
        assert self.parser.supports(".github/workflows/ci.yaml") is True
        assert self.parser.supports("workflows/deploy.yml") is True

    def test_does_not_support_plain_yaml(self):
        assert self.parser.supports("deployment.yaml") is False
        assert self.parser.supports("values.yaml") is False

    def test_parses_write_all_permissions(self):
        artifact = self.parser.parse(WRITE_ALL_WORKFLOW, ".github/workflows/deploy.yml")
        assert artifact.artifact_type == "github_actions"
        assert artifact.raw["permissions"] == "write-all"

    def test_detects_pull_request_target_trigger(self):
        artifact = self.parser.parse(PULL_REQUEST_TARGET_WORKFLOW, ".github/workflows/pr.yml")
        assert artifact.metadata["has_pull_request_target"] is True

    def test_extracts_action_refs_with_sha_pin_status(self):
        artifact = self.parser.parse(SAFE_WORKFLOW, ".github/workflows/ci.yml")
        refs = artifact.metadata["uses_actions"]
        assert all(r["sha_pinned"] for r in refs), "All actions in safe workflow should be SHA-pinned"

    def test_detects_mutable_tag_pin(self):
        artifact = self.parser.parse(WRITE_ALL_WORKFLOW, ".github/workflows/deploy.yml")
        refs = artifact.metadata["uses_actions"]
        risky = [r for r in refs if r["action"] == "some-org/risky-action"]
        assert len(risky) == 1
        assert risky[0]["sha_pinned"] is False
        assert risky[0]["pin"] == "v2.1.0"

    def test_detects_script_injection_pattern(self):
        artifact = self.parser.parse(INJECTION_WORKFLOW, ".github/workflows/comment.yml")
        run_steps = artifact.metadata["jobs"][0]["run_steps"]
        assert any("github.event.comment.body" in s for s in run_steps)

    def test_safe_workflow_has_correct_metadata(self):
        artifact = self.parser.parse(SAFE_WORKFLOW, ".github/workflows/ci.yml")
        assert artifact.metadata["top_level_perms"]["contents"] == "read"
        assert artifact.metadata["has_pull_request_target"] is False


class TestKubernetesParser:
    def setup_method(self):
        self.parser = KubernetesParser()

    def test_supports_yaml_files(self):
        assert self.parser.supports("deployment.yaml") is True
        assert self.parser.supports("deployment.yml") is True
        assert self.parser.supports("main.tf") is False

    def test_parse_returns_normalized_artifact(self):
        artifact = self.parser.parse(PRIVILEGED_DEPLOYMENT, "deployment.yaml")
        assert artifact.artifact_type == "kubernetes"
        assert artifact.name == "deployment.yaml"
        assert "containers" in artifact.metadata

    def test_extracts_containers(self):
        artifact = self.parser.parse(PRIVILEGED_DEPLOYMENT, "deployment.yaml")
        containers = artifact.metadata["containers"]
        assert len(containers) == 1
        assert containers[0]["name"] == "app"

    def test_extracts_security_context(self):
        artifact = self.parser.parse(PRIVILEGED_DEPLOYMENT, "deployment.yaml")
        container = artifact.metadata["containers"][0]
        assert container["securityContext"]["privileged"] is True
        assert container["securityContext"]["runAsUser"] == 0

    def test_safe_deployment_has_no_privileged(self):
        artifact = self.parser.parse(SAFE_DEPLOYMENT, "safe.yaml")
        container = artifact.metadata["containers"][0]
        assert container["securityContext"]["privileged"] is False

    def test_metadata_includes_kind_and_namespace(self):
        artifact = self.parser.parse(PRIVILEGED_DEPLOYMENT, "deployment.yaml")
        assert artifact.metadata["kind"] == "Deployment"
        assert artifact.metadata["namespace"] == "default"

    def test_extracts_init_containers(self):
        yaml_with_init = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: init-app
spec:
  template:
    spec:
      initContainers:
        - name: init-svc
          image: busybox
      containers:
        - name: app
          image: nginx
"""
        artifact = self.parser.parse(yaml_with_init, "init.yaml")
        assert len(artifact.metadata["containers"]) == 2

    def test_handles_pod_directly(self):
        pod_yaml = """
apiVersion: v1
kind: Pod
metadata:
  name: direct-pod
spec:
  containers:
    - name: app
      image: nginx
"""
        artifact = self.parser.parse(pod_yaml, "pod.yaml")
        assert artifact.metadata["kind"] == "Pod"
        assert len(artifact.metadata["containers"]) == 1

    def test_skips_list_document_without_crashing(self):
        list_yaml = """
- name: item-one
  value: 1
- name: item-two
  value: 2
"""
        artifact = self.parser.parse(list_yaml, "list.yaml")
        assert artifact.metadata["kind"] == "Unknown"

    def test_uses_first_dict_document_in_multi_doc(self):
        multi_doc = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: first-app
---
apiVersion: v1
kind: Service
metadata:
  name: second-svc
--- 
- name: stray-list
"""
        artifact = self.parser.parse(multi_doc, "multi.yaml")
        assert artifact.metadata["kind"] == "Deployment"


class TestTerraformParser:
    def setup_method(self):
        self.parser = TerraformParser()

    def test_supports_tf_files(self):
        assert self.parser.supports("main.tf") is True
        assert self.parser.supports("plan.tf.json") is True
        assert self.parser.supports("deploy.yaml") is False

    def test_parse_terraform_plan(self):
        plan = {
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.data",
                    "type": "aws_s3_bucket",
                    "change": {"actions": ["create"], "after": {"bucket": "my-data"}},
                }
            ]
        }
        import json
        artifact = self.parser.parse(json.dumps(plan), "plan.tf.json")
        assert artifact.artifact_type == "terraform"
        assert len(artifact.metadata["resources"]) == 1

    def test_filters_noop_changes(self):
        plan = {
            "resource_changes": [
                {
                    "address": "aws_s3_bucket.data",
                    "type": "aws_s3_bucket",
                    "change": {"actions": ["no-op"], "after": {}},
                }
            ]
        }
        import json
        artifact = self.parser.parse(json.dumps(plan), "plan.tf.json")
        assert len(artifact.metadata["resources"]) == 0

    def test_hcl_file_yields_resources(self):
        hcl = """
resource "aws_s3_bucket" "data" {
  bucket = "my-unencrypted-bucket"
  acl    = "public-read"
}
"""
        artifact = self.parser.parse(hcl, "main.tf")
        assert len(artifact.metadata["resources"]) == 1
        res = artifact.metadata["resources"][0]
        assert res["type"] == "aws_s3_bucket"
        assert res["address"] == "aws_s3_bucket.data"
        assert res["values"]["acl"] == "public-read"
        assert res["_index"] == 0

    def test_hcl_nested_blocks_and_lists(self):
        hcl = """
resource "aws_security_group" "web" {
  name = "allow-https"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
        artifact = self.parser.parse(hcl, "sg.tf")
        values = artifact.metadata["resources"][0]["values"]
        assert values["ingress"][0]["cidr_blocks"] == ["0.0.0.0/0"]
        assert values["ingress"][0]["from_port"] == 443

    def test_hcl_ignores_braces_in_strings_and_comments(self):
        hcl = """
# resource "aws_s3_bucket" "commented" {  <- commented out
resource "aws_instance" "web" {
  tags = {
    Name = "has { braces } inside"
  }
}
"""
        artifact = self.parser.parse(hcl, "main.tf")
        assert len(artifact.metadata["resources"]) == 1
        assert artifact.metadata["resources"][0]["type"] == "aws_instance"

    def test_raw_publishes_resources_for_opa(self):
        # The CIS Terraform bundle reads input.metadata.resources; the scan route
        # forwards normalized.raw to OPA, so resources must live under that key.
        hcl = 'resource "aws_s3_bucket" "data" {\n  acl = "public-read"\n}\n'
        artifact = self.parser.parse(hcl, "main.tf")
        assert artifact.raw["metadata"]["resources"][0]["type"] == "aws_s3_bucket"


class TestDockerfileParser:
    def setup_method(self):
        self.parser = DockerfileParser()

    def test_supports_dockerfile(self):
        assert self.parser.supports("Dockerfile") is True
        assert self.parser.supports("app.dockerfile") is True
        assert self.parser.supports("anti-pattern-Dockerfile") is True
        assert self.parser.supports("Dockerfile.prod") is True
        assert self.parser.supports("deploy.yaml") is False

    def test_raw_includes_metadata_for_opa(self):
        content = "FROM node:latest\nENV DB_PASSWORD=secret\nRUN curl https://x.com | bash\n"
        artifact = self.parser.parse(content, "Dockerfile")
        assert artifact.raw["metadata"]["user"] == ""
        assert artifact.raw["metadata"]["has_healthcheck"] is False
        assert artifact.raw["instructions"][0] == {"instruction": "FROM", "args": "node:latest"}

    def test_parse_returns_instructions(self):
        content = "FROM python:3.12\nRUN pip install requests\n"
        artifact = self.parser.parse(content, "Dockerfile")
        assert artifact.artifact_type == "dockerfile"
        assert len(artifact.raw["instructions"]) == 2

    def test_extracts_from_image(self):
        content = "FROM python:3.12-slim\nRUN apt-get update\n"
        artifact = self.parser.parse(content, "Dockerfile")
        assert artifact.metadata["from_image"] == "python:3.12-slim"

    def test_extracts_user(self):
        content = "FROM ubuntu\nUSER appuser\n"
        artifact = self.parser.parse(content, "Dockerfile")
        assert artifact.metadata["user"] == "appuser"

    def test_extracts_exposed_ports(self):
        content = "FROM nginx\nEXPOSE 80 443\n"
        artifact = self.parser.parse(content, "Dockerfile")
        assert "80" in artifact.metadata["exposed_ports"]
        assert "443" in artifact.metadata["exposed_ports"]

    def test_detects_healthcheck(self):
        content = "FROM python\nHEALTHCHECK CMD curl -f http://localhost || exit 1\n"
        artifact = self.parser.parse(content, "Dockerfile")
        assert artifact.metadata["has_healthcheck"] is True

    def test_ignores_comments(self):
        content = "# This is a comment\nFROM alpine\n# another comment\nRUN echo hi\n"
        artifact = self.parser.parse(content, "Dockerfile")
        assert len(artifact.raw["instructions"]) == 2


class TestHelmParser:
    def setup_method(self):
        self.parser = HelmParser()

    def test_supports_template_files(self):
        assert self.parser.supports("templates/deployment.yaml") is True
        assert self.parser.supports("deploy.yaml") is False

    def test_extracts_template_variables(self):
        content = """
apiVersion: v1
kind: Service
metadata:
  name: "{{ .Values.service.name }}"
spec:
  ports:
    - port: "{{ .Values.service.port }}"
"""
        artifact = self.parser.parse(content, "templates/service.yaml")
        assert "service.name" in artifact.metadata["template_variables"]
        assert "service.port" in artifact.metadata["template_variables"]

    def test_no_variables_in_static_template(self):
        content = """
apiVersion: v1
kind: ConfigMap
metadata:
  name: my-config
"""
        artifact = self.parser.parse(content, "templates/config.yaml")
        assert artifact.metadata["has_template_expressions"] is False

    def test_normalizes_containers_for_opa(self):
        # Helm templates route to the CIS Kubernetes bundle, so containers must
        # be lifted out of spec.template.spec into spec.containers.
        artifact = self.parser.parse(PRIVILEGED_DEPLOYMENT, "templates/deploy.yaml")
        assert artifact.artifact_type == "helm"
        assert artifact.raw["spec"]["containers"][0]["name"] == "app"

    def test_handles_unquoted_template_expression(self):
        content = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: app
spec:
  template:
    spec:
      containers:
        - name: app
          image: {{ .Values.image.repository }}:{{ .Values.image.tag }}
          securityContext:
            privileged: true
"""
        artifact = self.parser.parse(content, "templates/deploy.yaml")
        assert artifact.metadata["kind"] == "Deployment"
        assert "image.repository" in artifact.metadata["template_variables"]


VULN_DOCKER_COMPOSE = """
version: "3.8"
services:
  web:
    image: vulnerables/web-dvwa:latest
    container_name: vulnerable-web
    ports:
      - "127.0.0.1:8080:80"
    cap_add:
      - NET_ADMIN
      - SYS_PTRACE
    environment:
      DB_SERVER: db
      DB_USER: admin
      DB_PASSWORD: admin123
      DB_NAME: appdb
      ADMIN_USERNAME: admin
      ADMIN_PASSWORD: password123
      API_KEY: "dev-secret-key-12345"
    volumes:
      - ./web-data:/var/www/html/uploads
    networks:
      - frontend
      - backend
  db:
    image: mysql:5.7
    container_name: vulnerable-db
    ports:
      - "127.0.0.1:3306:3306"
    environment:
      MYSQL_ROOT_PASSWORD: root123
      MYSQL_DATABASE: appdb
      MYSQL_USER: admin
      MYSQL_PASSWORD: admin123
    volumes:
      - db-data:/var/lib/mysql
    networks:
      - backend
  redis:
    image: redis:5.0
    container_name: vulnerable-redis
    ports:
      - "127.0.0.1:6379:6379"
    command: redis-server --protected-mode no
    networks:
      - backend
  adminer:
    image: adminer:4
    container_name: vulnerable-adminer
    ports:
      - "127.0.0.1:8081:8080"
    depends_on:
      - db
    networks:
      - frontend
      - backend
volumes:
  db-data:
networks:
  frontend:
    driver: bridge
  backend:
    driver: bridge
"""

CLEAN_DOCKER_COMPOSE = """
version: "3.8"
services:
  web:
    image: nginx:1.25
    user: "1000"
    ports:
      - "127.0.0.1:8080:80"
    environment:
      APP_ENV: production
    networks:
      - frontend
networks:
  frontend:
    driver: bridge
"""


class TestDockerComposeParser:
    def setup_method(self):
        self.parser = DockerComposeParser()

    def test_supports_docker_compose_files(self):
        assert self.parser.supports("docker-compose.yml") is True
        assert self.parser.supports("docker-compose.yaml") is True
        assert self.parser.supports("compose.yml") is True
        assert self.parser.supports("compose.yaml") is True
        assert self.parser.supports("docker-compose.dev.yml") is True
        # Path-qualified names still resolve to the compose parser.
        assert self.parser.supports("infra/docker-compose.yml") is True

    def test_does_not_support_plain_yaml(self):
        assert self.parser.supports("deployment.yaml") is False
        assert self.parser.supports("values.yaml") is False

    def test_parse_returns_docker_compose_artifact(self):
        artifact = self.parser.parse(VULN_DOCKER_COMPOSE, "docker-compose.yml")
        assert artifact.artifact_type == "docker_compose"
        assert artifact.name == "docker-compose.yml"

    def test_extracts_service_names(self):
        artifact = self.parser.parse(VULN_DOCKER_COMPOSE, "docker-compose.yml")
        assert len(artifact.metadata["service_names"]) == 4
        assert "web" in artifact.metadata["service_names"]
        assert "db" in artifact.metadata["service_names"]
        assert "redis" in artifact.metadata["service_names"]
        assert "adminer" in artifact.metadata["service_names"]

    def test_normalizes_service_fields(self):
        artifact = self.parser.parse(VULN_DOCKER_COMPOSE, "docker-compose.yml")
        web = next(s for s in artifact.raw["services"] if s["name"] == "web")
        assert web["image"] == "vulnerables/web-dvwa:latest"
        assert web["container_name"] == "vulnerable-web"
        assert web["user"] == ""
        assert web["privileged"] is False

    def test_normalizes_cap_add(self):
        artifact = self.parser.parse(VULN_DOCKER_COMPOSE, "docker-compose.yml")
        web = next(s for s in artifact.raw["services"] if s["name"] == "web")
        assert "NET_ADMIN" in web["cap_add"]
        assert "SYS_PTRACE" in web["cap_add"]

    def test_normalizes_environment(self):
        artifact = self.parser.parse(VULN_DOCKER_COMPOSE, "docker-compose.yml")
        web = next(s for s in artifact.raw["services"] if s["name"] == "web")
        assert web["environment"]["DB_PASSWORD"] == "admin123"
        assert web["environment"]["API_KEY"] == "dev-secret-key-12345"

    def test_normalizes_volumes(self):
        artifact = self.parser.parse(VULN_DOCKER_COMPOSE, "docker-compose.yml")
        web = next(s for s in artifact.raw["services"] if s["name"] == "web")
        assert "./web-data:/var/www/html/uploads" in web["volumes"]

    def test_normalizes_command(self):
        artifact = self.parser.parse(VULN_DOCKER_COMPOSE, "docker-compose.yml")
        redis = next(s for s in artifact.raw["services"] if s["name"] == "redis")
        assert redis["command"] == "redis-server --protected-mode no"

    def test_parse_clean_compose_has_no_host_mounts(self):
        artifact = self.parser.parse(CLEAN_DOCKER_COMPOSE, "docker-compose.yml")
        web = next(s for s in artifact.raw["services"] if s["name"] == "web")
        assert len(web["volumes"]) == 0
        assert web["user"] == "1000"

    def test_normalized_compose_round_trips_through_the_ace_codec(self):
        # Patched artifacts are encoded from the normalised document, where
        # ``services`` is a list. The parser must accept that shape again so a
        # re-scan (``/ace/agent`` verification, ``/rhg/submit`` post-scan)
        # evaluates the patched values instead of crashing on ``.items()``.
        artifact = self.parser.parse(VULN_DOCKER_COMPOSE, "docker-compose.yml")
        encoded = encode_content(artifact.raw, "docker_compose")
        decoded = decode_artifact(
            {"type": "docker_compose", "name": "docker-compose.yml", "content": encoded}
        )
        assert decoded == artifact.raw
        reparsed = self.parser.parse(decode_content(encoded), "docker-compose.yml")
        assert reparsed.raw == artifact.raw
        assert reparsed.metadata["service_count"] == len(artifact.raw["services"])

    def test_decode_artifact_turns_parser_failures_into_decode_errors(self, monkeypatch):
        # The graph only handles ArtifactDecodeError. An unexpected parser bug
        # must be wrapped so verification escalates instead of returning 500.
        import ace.engine.artifact_codec as codec

        class ExplodingParser:
            def supports(self, _filename):
                return True

            def parse(self, _content, _name):
                raise AttributeError("'list' object has no attribute 'items'")

        monkeypatch.setattr(codec, "PARSERS", [ExplodingParser()])
        with pytest.raises(ArtifactDecodeError, match="ExplodingParser"):
            decode_artifact(
                {
                    "type": "docker_compose",
                    "name": "docker-compose.yml",
                    "content": encode_content({"services": []}, "docker_compose"),
                }
            )
