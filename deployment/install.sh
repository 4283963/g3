#!/bin/bash
#
# Quick install script for G3
#

set -e

echo "============================================="
echo "  G3 - 无侵入式微服务流量审计系统 安装脚本"
echo "============================================="
echo ""

# Check root
if [ "$EUID" -ne 0 ]; then
    echo "请使用 root 权限运行此脚本"
    exit 1
fi

# Detect OS
if [ -f /etc/os-release ]; then
    . /etc/os-release
    OS=$ID
else
    echo "无法检测操作系统"
    exit 1
fi

echo "检测到操作系统: $OS"
echo ""

# Install dependencies based on OS
install_deps() {
    case $OS in
        ubuntu|debian)
            echo "安装系统依赖..."
            apt update -qq
            apt install -y -qq \
                build-essential \
                clang \
                llvm \
                libbpf-dev \
                linux-headers-$(uname -r) \
                ca-certificates \
                curl \
                gnupg \
                lsb-release
            ;;
        centos|rhel|rocky)
            echo "安装系统依赖..."
            yum install -y -q \
                gcc \
                clang \
                llvm \
                libbpf-devel \
                kernel-headers \
                kernel-devel \
                ca-certificates \
                curl
            ;;
        *)
            echo "不支持的操作系统: $OS"
            exit 1
            ;;
    esac
}

install_docker() {
    echo "安装 Docker..."
    
    case $OS in
        ubuntu|debian)
            install -m 0755 -d /etc/apt/keyrings
            curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
            chmod a+r /etc/apt/keyrings/docker.gpg
            echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | tee /etc/apt/sources.list.d/docker.list > /dev/null
            apt update -qq
            apt install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin
            ;;
        centos|rhel|rocky)
            yum install -y -q yum-utils
            yum-config-manager --add-repo https://download.docker.com/linux/centos/docker-ce.repo
            yum install -y -q docker-ce docker-ce-cli containerd.io docker-compose-plugin
            ;;
    esac

    systemctl enable --now docker
    echo "Docker 安装完成"
}

verify_kernel() {
    echo "检查内核版本..."
    KERNEL_VERSION=$(uname -r | cut -d. -f1-2)
    KERNEL_MAJOR=$(echo $KERNEL_VERSION | cut -d. -f1)
    KERNEL_MINOR=$(echo $KERNEL_VERSION | cut -d. -f2)

    if [ "$KERNEL_MAJOR" -lt 5 ] || ([ "$KERNEL_MAJOR" -eq 5 ] && [ "$KERNEL_MINOR" -lt 15 ]); then
        echo "警告: 内核版本 $KERNEL_VERSION 低于要求的 5.15"
        echo "eBPF 功能可能无法正常工作"
        read -p "是否继续? (y/N) " -n 1 -r
        echo
        if [[ ! $REPLY =~ ^[Yy]$ ]]; then
            exit 1
        fi
    else
        echo "内核版本检查通过: $KERNEL_VERSION"
    fi

    if [ ! -f /sys/kernel/btf/vmlinux ]; then
        echo "警告: 系统未启用 BTF (CONFIG_DEBUG_INFO_BTF=y)"
        echo "需要重新编译内核或使用支持 BTF 的发行版"
    fi
}

check_bpf() {
    echo "检查 BPF 支持..."
    if command -v bpftool &> /dev/null; then
        bpftool version
    else
        echo "警告: bpftool 未安装"
    fi
}

clone_project() {
    if [ ! -d "G3" ]; then
        echo "克隆项目..."
        git clone https://github.com/g3-audit/G3.git
    fi
    cd G3
}

deploy_services() {
    echo "部署 G3 服务..."
    docker compose up -d
    
    echo "等待服务启动..."
    sleep 10
    
    echo "检查服务状态..."
    docker compose ps
}

verify_deployment() {
    echo "验证部署..."
    
    echo "检查 storage-engine..."
    curl -s http://localhost:8080/api/v1/health | grep -q "ok" && echo "✓ storage-engine 正常" || echo "✗ storage-engine 异常"
    
    echo "检查 audit-analyzer..."
    curl -s http://localhost:9090/health | grep -q "ok" && echo "✓ audit-analyzer 正常" || echo "✗ audit-analyzer 异常"
    
    echo ""
    echo "============================================="
    echo "  安装完成!"
    echo "============================================="
    echo ""
    echo "访问地址:"
    echo "  Storage Engine API: http://localhost:8080/api/v1"
    echo "  Audit Analyzer API: http://localhost:9090"
    echo ""
    echo "文档: ./docs/"
}

# Main
verify_kernel
check_bpf
install_deps
install_docker
clone_project
deploy_services
verify_deployment
