resource "aws_vpc" "honeypot" {
  cidr_block           = "10.10.0.0/16"
  enable_dns_hostnames = true

  tags = { Name = "honeypot-vpc" }
}

resource "aws_internet_gateway" "honeypot" {
  vpc_id = aws_vpc.honeypot.id
  tags   = { Name = "honeypot-igw" }
}

resource "aws_subnet" "honeypot" {
  vpc_id                  = aws_vpc.honeypot.id
  cidr_block              = "10.10.1.0/24"
  map_public_ip_on_launch = true

  tags = { Name = "honeypot-subnet" }
}

resource "aws_route_table" "honeypot" {
  vpc_id = aws_vpc.honeypot.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.honeypot.id
  }

  tags = { Name = "honeypot-rt" }
}

resource "aws_route_table_association" "honeypot" {
  subnet_id      = aws_subnet.honeypot.id
  route_table_id = aws_route_table.honeypot.id
}

# Allow all common attack ports inbound — honeypot must be reachable
resource "aws_security_group" "honeypot" {
  name        = "honeypot-sg"
  description = "Honeypot: allow attacker inbound, restrict outbound"
  vpc_id      = aws_vpc.honeypot.id

  dynamic "ingress" {
    for_each = [21, 22, 23, 25, 80, 443, 445, 1433, 3306, 3389, 5432, 5900, 8080, 8443]
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }

  ingress {
    from_port   = -1
    to_port     = -1
    protocol    = "icmp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  # Allow outbound HTTPS only (CloudWatch agent, SSM, Secrets Manager)
  # Prevents honeypot being used as jump host
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "HTTPS to AWS APIs only"
  }

  tags = { Name = "honeypot-sg" }
}
