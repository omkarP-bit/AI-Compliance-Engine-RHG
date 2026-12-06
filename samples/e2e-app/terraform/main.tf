# Patchable Terraform fixture for the live end-to-end test.
#
# The public-read ACL (CRITICAL) and missing encryption (HIGH) are both
# remediated by OPA patch rules, so this artifact proves the release loop
# handles a second artifact type in the same run.
resource "aws_s3_bucket" "release_artifacts" {
  bucket = "e2e-release-artifacts"
  acl    = "public-read"
}

resource "aws_instance" "api" {
  ami           = "ami-0123456789abcdef0"
  instance_type = "t3.micro"

  tags = {
    Name = "e2e-api"
  }
}
