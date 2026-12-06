# Deliberately vulnerable image fixture for the live end-to-end test.
#
# The floating base tag and missing HEALTHCHECK are non-patchable policy
# findings: they must be reported, never auto-mutated, and must stay below the
# HIGH gate threshold so a successfully hardened release can still pass.
FROM ubuntu:latest
RUN apt-get update && apt-get install -y curl
COPY . /app
WORKDIR /app
USER root
EXPOSE 8080
CMD ["bash"]
