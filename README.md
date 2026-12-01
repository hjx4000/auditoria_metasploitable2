# Auditoria de Autenticação e Prevenção contra Força Bruta (Kali Linux & Metasploitable 2)

Projeto prático desenvolvido durante o bootcamp de Cibersegurança (DIO + Santander), focado na compreensão de vetores de ataque baseados em credenciais (FTP, Formulários Web e SMB), na validação manual dos acessos obtidos e na definição de controles defensivos.

## 1. Arquitetura do Ambiente
- **Virtualizador:** Oracle VirtualBox
- **Rede:** Modo Bridge na rede local (`192.168.1.0/24`), com conectividade validada entre atacante e alvo
- **Máquina Auditora:** Kali Linux (`hjx4`, diretório de trabalho em `~/Área de trabalho/projeto-dio-medusa/`, com script `Ftp_Brute.SH`)
- **Máquina Alvo:** Metasploitable 2 (`192.168.1.216`)
- **Wordlists Customizadas:** `usuarios.txt` e `senhas.txt` em `Wordlists/` 

## 2. Metodologia e Cenários Avaliados
### 2.1 Reconhecimento Inicial
- Identificação de conectividade de rede, portas abertas (`21/tcp` FTP, `80/tcp` HTTP, `139/tcp` e `445/tcp` SMB) e versões de serviços ativos no Metasploitable 2 (`192.168.1.216`), além da preparação das wordlists.
- **Evidências:** `Imagens/01-identificacao-rede.png` e `Imagens/02-wordlists-customizadas.png`.

### 2.2 Auditoria de Credenciais em FTP
- **Objetivo:** Validar a resistência de contas locais no serviço `vsftpd` (`vsFTPd 2.3.4`, porta `21/tcp`).
- **Comandos e Observações:** O ataque automatizado com `medusa -h 192.168.1.216 -U usuarios.txt -P senhas.txt -M ftp` (apoiado por `Ftp_Brute.SH`) identificou credenciais válidas (`postgres:postgres` e `msfadmin:msfadmin` marcadas como `[SUCCESS]`). A autenticação foi validada manualmente via cliente `ftp 192.168.1.216` com `msfadmin`, resultando em `230 Login successful` e listagem de diretório (`ls`).
- **Evidências:** `Imagens/03a-medusa-ftp-credenciais-encontradas.png` e `Imagens/03b-validacao-acesso-ftp-msfadmin.png`.

### 2.3 Automação em Formulário Web (DVWA)
- **Objetivo:** Analisar a autenticação e a ausência de controle de taxa no endpoint de login do DVWA (`http://192.168.1.216/dvwa/login.php`, nível `low`).
- **Comandos e Observações:** Via DevTools (aba **Rede**), mapeou-se a requisição `POST` para `/dvwa/login.php` com os campos `username`, `password` e `Login=Login`, além dos cookies `PHPSESSID` e `security=low` (resposta `302`). Inicialmente, o Medusa (`-M web-form`) apresentou erro `302` no tratamento de redirecionamentos/sessão. Em seguida, utilizou-se o **THC-Hydra** (`hydra -L usuarios.txt -P senhas.txt 192.168.1.216 http-post-form "/dvwa/login.php:username=^USER^&password=^PASS^&Login=Login:F=Login failed" -t 2 -f`), identificando a credencial válida **`admin:password`** e permitindo o acesso à área autenticada da aplicação.
- **Evidências:** `Imagens/04-mapeamento-dvwa-web.png`, `Imagens/04a-mapeamento-dvwa-web.png`, `Imagens/04b-mapeamento-dvwa-web.png`, `Imagens/05-dvwa-medusa-erro-302.png`, `Imagens/05b-hydra-dvwa-credenciais.png` e `Imagens/06-dvwa-acesso-autenticado-admin.png`.

### 2.4 Enumeração e Password Spraying em SMB
- **Objetivo:** Identificar usuários/compartilhamentos expostos via SMB/RPC (`139/tcp` e `445/tcp`) no alvo `192.168.1.216` e testar senhas padrão.
- **Comandos e Observações:** Na enumeração prévia com `smbclient -L //192.168.1.216 -N` e `enum4linux -a 192.168.1.216`, confirmou-se sessão nula permitida (`''`), grupo de trabalho `WORKGROUP`, nome NetBIOS `METASPLOITABLE` e compartilhamentos como `print$`, `tmp`, `opt`, `IPC$` e `ADMIN$` (`Samba 3.0.20-Debian`). Após consultar as opções do módulo (`medusa -M smbnt -q`) e ajustar `usuarios.txt` e `senhas.txt`, executou-se `medusa -h 192.168.1.216 -U usuarios.txt -P senhas.txt -M smbnt -t 2`, obtendo a credencial válida **`msfadmin:msfadmin`** (`[SUCCESS (ADMIN$ - Access Allowed)]`). Na validação via `smbclient`, o acesso anônimo a `ADMIN$` foi negado (`NT_STATUS_ACCESS_DENIED`), a autenticação com `msfadmin%msfadmin` conectou ao recurso (com `NT_STATUS_NETWORK_ACCESS_DENIED` ao listar `ADMIN$` do tipo `IPC`), a listagem completa (`smbclient -L`) revelou também a partilha `msfadmin` (`Home Directories`) e a conexão a `//192.168.1.216/tmp` permitiu listar o conteúdo (`ls`) do diretório.
- **Evidências:** `Imagens/07a-enumeracao-smbclient-enum4linux.png`, `Imagens/07b-enumeracao-enum4linux-netbios-sessao.png`, `Imagens/08a-medusa-smbnt-opcoes.png`, `Imagens/08b-medusa-smbnt-execucao.png` e `Imagens/09-smbclient-acesso-msfadmin-tmp.png`.

## 3. Recomendações de Mitigação (Hardening)
As medidas abaixo correspondem diretamente às falhas exploradas durante os testes no ambiente:

- **Contra credenciais fracas e tráfego em texto claro no FTP (`vsftpd`):**
  - **Substituição de protocolo:** Desabilitar o FTP tradicional (`21/tcp`), que transmite usuário e senha sem criptografia, migrando para **SFTP** (via SSH) ou **FTPS**.
  - **Política de senhas e contas padrão:** Eliminar ou alterar imediatamente contas com senhas triviais/iguais ao nome de usuário (`msfadmin:msfadmin`, `postgres:postgres`), exigindo senhas complexas e únicas.
  - **Bloqueio automatizado:** Implantar ferramentas como **Fail2ban** para banir temporariamente IPs após múltiplas falhas consecutivas de autenticação no `vsftpd`.

- **Contra força bruta e automação em Formulários Web (DVWA):**
  - **Eliminação de credenciais padrão:** Alterar o par padrão `admin:password` logo na implantação e aplicar armazenamento seguro com hash forte.
  - **Controle de taxa e proteção anti-automação:** Configurar no servidor web/WAF, bloqueio progressivo de conta e desafio **CAPTCHA** após poucas tentativas inválidas.
  - **Proteção de sessão e requisição:** Exigir tokens **anti-CSRF** válidos em cada submissão de login e configurar cookies de sessão com flags `HttpOnly`, `Secure` e `SameSite`.

- **Contra enumeração anônima e acesso indevido no SMB (`Samba`):**
  - **Atualização e remoção de protocolos legados:** Atualizar o serviço Samba (`3.0.20-Debian` apresenta vulnerabilidades críticas conhecidas) e desativar o protocolo legado **SMBv1** (`min protocol = SMB2` no `smb.conf`).
  - **Bloqueio de sessões nulas/anônimas:** Restringir listagens sem autenticação (`restrict anonymous = 2` no Samba) para impedir que `smbclient -N` e `enum4linux` extraiam compartilhamentos, grupo de trabalho e informações do sistema.
  - **Segmentação de rede e permissões:** Restringir o tráfego das portas `139/tcp` e `445/tcp` via firewall, apenas às sub-redes ou hosts administrativos autorizados, e remover permissões de leitura/escrita irrestritas em compartilhamentos como `tmp` e `opt`.

## 4. Lições Aprendidas
- Comparar ferramentas e interpretar corretamente redirecionamentos HTTP, cookies de sessão, sinais de falha e permissões de compartilhamento evita falsos positivos e acelera a validação de vulnerabilidades reais.
- Combinar políticas de senha forte, bloqueio/rate limiting, atualização de serviços e monitoramento centralizado de logs reduz tanto a superfície de ataques de força bruta quanto o impacto de password spraying, mantendo a usabilidade para usuários legítimos.
