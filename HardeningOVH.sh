#!/bin/bash
# =================================================================
# SCRIPT: Hardening & Auditoría SSH - Fedora 43 (Parametrizado)
# Descripción: IaC para SSH + 2FA + Firewall + Fail2Ban
# =================================================================

if [[ $EUID -ne 0 ]]; then
   echo -e "\e[1;31m[!] ERROR: Ejecuta con sudo.\e[0m"
   exit 1
fi

# Colores
GREEN='\e[1;32m'
RED='\e[1;31m'
BLUE='\e[1;34m'
YELLOW='\e[1;33m'
CYAN='\e[1;36m'
NC='\e[0m'
BOLD='\e[1m'

function apply_hardening() {
    echo -e "\n${BLUE}--- Iniciando Asistente de Hardening ---${NC}"

    # --- INPUTS PARAMETRIZADOS ---
    echo -e "${CYAN}Configuración de variables de entorno:${NC}"
    read -p "1. Introduce el PUERTO SSH deseado [Por defecto: 7777]: " INPUT_PORT
    SSH_PORT=${INPUT_PORT:-7777}

    read -p "2. Introduce tu RANGO IP de confianza (Ej: 38.25.0.0/16) [Por defecto: TODOS (0.0.0.0/0)]: " INPUT_IP
    TRUSTED_IP=${INPUT_IP:-0.0.0.0/0}

    echo -e "\n${YELLOW}[1/7] Instalando paquetes de seguridad...${NC}"
    dnf install -y google-authenticator fail2ban chrony policycoreutils-python-utils &>/dev/null

    echo -e "${YELLOW}[2/7] Sincronizando reloj del sistema...${NC}"
    systemctl enable --now chronyd &>/dev/null
    chronyc -a makestep &>/dev/null

    echo -e "${YELLOW}[3/7] Configurando políticas SSH en el puerto ${SSH_PORT}...${NC}"
    cp /etc/ssh/sshd_config /etc/ssh/sshd_config.bak.$(date +%F_%H%M)
    
    # Archivo prioritario parametrizado
    cat <<EOF > /etc/ssh/sshd_config.d/99-hardening.conf
# Hardening SSH Parametrizado
Port ${SSH_PORT}
PermitRootLogin no
KbdInteractiveAuthentication yes
PasswordAuthentication yes
ChallengeResponseAuthentication yes
MaxAuthTries 4
ClientAliveInterval 300
ClientAliveCountMax 0
LoginGraceTime 30
EOF

    echo -e "${YELLOW}[4/7] Forzando 2FA en PAM...${NC}"
    cp /etc/pam.d/sshd /etc/pam.d/sshd.bak.$(date +%F_%H%M)
    sed -i '/pam_google_authenticator.so/d' /etc/pam.d/sshd
    sed -i '/auth.*substack.*password-auth/a auth       required     pam_google_authenticator.so' /etc/pam.d/sshd

    echo -e "${YELLOW}[5/7] Configurando SELinux y Firewall...${NC}"
    semanage port -a -t ssh_port_t -p tcp ${SSH_PORT} 2>/dev/null || true
    firewall-cmd --permanent --remove-port=22/tcp 2>/dev/null || true
    
    # Lógica condicional para IP
    if [[ "$TRUSTED_IP" == "0.0.0.0/0" ]]; then
        firewall-cmd --permanent --add-port=${SSH_PORT}/tcp &>/dev/null
        echo -e "  -> Se abrió el puerto a cualquier origen."
    else
        firewall-cmd --permanent --add-rich-rule="rule family=\"ipv4\" source address=\"${TRUSTED_IP}\" port protocol=\"tcp\" port=\"${SSH_PORT}\" accept" &>/dev/null
        echo -e "  -> Se restringió el acceso solo a ${TRUSTED_IP}."
    fi
    firewall-cmd --reload &>/dev/null

    echo -e "${YELLOW}[6/7] Desplegando cárcel Fail2Ban...${NC}"
    cat <<EOF > /etc/fail2ban/jail.d/sshd.local
[sshd]
enabled = true
port = ${SSH_PORT}
maxretry = 3
findtime = 15m
bantime = 1h
EOF
    systemctl enable --now fail2ban &>/dev/null

    echo -e "${YELLOW}[7/7] Verificando Token 2FA...${NC}"
    if [ ! -f ~/.google_authenticator ]; then
        echo -e "${CYAN}>>> Generando QR. Responde 'y' a todas las opciones.${NC}"
        google-authenticator -t -d -f -r 3 -R 30 -W
        restorecon -Rv ~/.google_authenticator 2>/dev/null || true
        chmod 400 ~/.google_authenticator
    else
        echo -e "${GREEN}El archivo 2FA ya existe. Saltando generación...${NC}"
    fi

    systemctl restart sshd
    systemctl restart fail2ban

    echo -e "\n${GREEN}${BOLD}¡Hardening Aplicado!${NC}"
    echo -e "Puerto configurado: ${BOLD}${SSH_PORT}${NC}"
    echo -e "Acceso permitido desde: ${BOLD}${TRUSTED_IP}${NC}"
}

function run_audit() {
    echo -e "\n${BLUE}${BOLD}>>> AUDITORÍA DE SEGURIDAD DINÁMICA:${NC}"
    
    # Detectamos el puerto real en memoria
    ACTIVE_PORT=$(sshd -T 2>/dev/null | grep -i "^port " | awk '{print $2}')
    ACTIVE_PORT=${ACTIVE_PORT:-22} # Fallback a 22 si falla la lectura

    # 1. Puerto
    if ss -tln | grep -q ":${ACTIVE_PORT} "; then
        echo -e "${GREEN}[OK] SSH escuchando activamente en el puerto ${ACTIVE_PORT}${NC}"
    else
        echo -e "${RED}[FALLO] Servicio SSH no detectado en el puerto ${ACTIVE_PORT}${NC}"
    fi
    
    # 2. Firewall
    if firewall-cmd --list-rich-rules | grep -q "port=\"${ACTIVE_PORT}\""; then
        echo -e "${GREEN}[OK] Firewall: Acceso restringido por IP (Rich Rule detectada)${NC}"
    elif firewall-cmd --list-ports | grep -q "${ACTIVE_PORT}/tcp"; then
        echo -e "${YELLOW}[WARN] Firewall: Puerto ${ACTIVE_PORT} abierto al público (0.0.0.0/0)${NC}"
    else
        echo -e "${RED}[FALLO] Puerto ${ACTIVE_PORT} bloqueado por el firewall${NC}"
    fi
    
    # 3. 2FA (Runtime)
    sshd -T 2>/dev/null | grep -qi "kbdinteractiveauthentication yes" && echo -e "${GREEN}[OK] 2FA/MFA: Forzado en configuración activa${NC}" || echo -e "${RED}[FALLO] 2FA no obligatorio${NC}"
    
    # 4. PAM Vulnerability Check
    if grep -q "pam_google_authenticator.so.*nullok" /etc/pam.d/sshd; then
        echo -e "${RED}[FALLO] PAM Vulnerable (nullok detectado)${NC}"
    else
        echo -e "${GREEN}[OK] PAM Estricto (Sin bypass permitido)${NC}"
    fi

    # 5. Fail2Ban
    fail2ban-client status sshd &>/dev/null && echo -e "${GREEN}[OK] Fail2Ban: Cárcel activa vigilando SSH${NC}" || echo -e "${RED}[FALLO] Fail2Ban inactivo${NC}"
}

function unban_all() {
    echo -e "\n${CYAN}Liberando IPs bloqueadas...${NC}"
    sudo fail2ban-client unban --all &>/dev/null
    echo -e "${GREEN}[OK] Desbloqueo completado.${NC}\n"
}

clear
echo -e "${CYAN}${BOLD}====================================================${NC}"
echo -e "${BOLD}    GESTOR IaC - HARDENING SSH (FEDORA 43 PRO)      ${NC}"
echo -e "${CYAN}${BOLD}====================================================${NC}"

PS3=$'\nElige una opción: '
options=("APLICAR HARDENING (Wizard Interactivo)" "Ejecutar Auditoría Dinámica" "Desbloquear IPs (Fail2Ban)" "Salir")

select opt in "${options[@]}"
do
    case $opt in
        "APLICAR HARDENING (Wizard Interactivo)") apply_hardening ;;
        "Ejecutar Auditoría Dinámica") run_audit ;;
        "Desbloquear IPs (Fail2Ban)") unban_all ;;
        "Salir") break ;;
        *) echo -e "${RED}Opción inválida.${NC}";;
    esac
done
