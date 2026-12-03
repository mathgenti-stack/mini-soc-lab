"""Módulo "Software: o básico" (fase 1): Python, JavaScript e Bancos de Dados/SQL, ao lado dos tópicos que já existiam
de Representação de Dados e Codificação. Mesmo formato de topicos_novos.py; o quiz fica em SW_Q (formato de quiz_novo.py)."""

PYTHON = {
    "id": "python",
    "n": "Python: o básico",
    "ic": "🐍",
    "tags": ["Python"],
    "st": """<p class="mu">Você não precisa ser programador para trabalhar em suporte ou SOC, mas precisa <b>ler</b> um script e entender o que ele faz. Python é a linguagem que mais aparece: automação, análise de logs, ferramentas de segurança.</p>
<h3>O que é, em uma frase</h3>
<p>Python é uma <b>linguagem de programação</b>: um jeito de escrever instruções que o computador segue, uma por uma, de cima para baixo. É <b>interpretada</b>: o programa <code>python</code> lê o arquivo <code>.py</code> e executa na hora, sem precisar "compilar" antes.</p>
<h3>Comparação do dia a dia</h3>
<p>Um programa é uma <b>receita</b>. Os ingredientes são os <b>dados</b> (guardados em variáveis), os passos são as <b>instruções</b>, e às vezes a receita diz "se a massa estiver mole, junte farinha" (<b>if</b>) ou "mexa 10 vezes" (<b>repetição</b>).</p>
<h3>Variáveis: caixinhas com nome</h3>
<pre>usuario = "j.silva"
tentativas = 3
bloqueado = False</pre>
<ul>
<li>O <code>=</code> <b>guarda</b> um valor na variável. Não é "igual" da matemática.</li>
<li>O nome fica à esquerda, o valor à direita. Depois é só usar o nome: <code>print(usuario)</code> mostra <code>j.silva</code>.</li>
</ul>
<h3>Os tipos de dado principais</h3>
<table><tr><th>Tipo</th><th>O que guarda</th><th>Exemplo</th></tr>
<tr><td><b>str</b> (string)</td><td>Texto</td><td><code>"Falha de login"</code></td></tr>
<tr><td><b>int</b></td><td>Número inteiro</td><td><code>4625</code></td></tr>
<tr><td><b>float</b></td><td>Número com casas decimais</td><td><code>98.6</code></td></tr>
<tr><td><b>bool</b></td><td>Verdadeiro ou falso</td><td><code>True</code>, <code>False</code></td></tr>
<tr><td><b>list</b></td><td>Lista em ordem</td><td><code>["10.0.0.5", "10.0.0.7"]</code></td></tr>
<tr><td><b>dict</b></td><td>Pares chave → valor</td><td><code>{"user": "ana", "ip": "10.0.0.5"}</code></td></tr></table>
<p><code>type(4625)</code> mostra o tipo. Isso importa: <code>"4625"</code> (texto) e <code>4625</code> (número) são coisas diferentes.</p>
<h3>String: texto entre aspas</h3>
<ul>
<li>String é uma <b>sequência de caracteres</b>: letras, números, espaços, símbolos. Vai entre aspas simples ou duplas: <code>'abc'</code> ou <code>"abc"</code>.</li>
<li>Cada caractere tem uma <b>posição (índice)</b>, que começa em <b>0</b>: em <code>s = "admin"</code>, <code>s[0]</code> é <code>"a"</code> e <code>s[-1]</code> é o último, <code>"n"</code>.</li>
<li><b>Fatiar:</b> <code>s[0:3]</code> pega do 0 até antes do 3: <code>"adm"</code>.</li>
<li><b>Juntar:</b> <code>"admin" + "123"</code> dá <code>"admin123"</code>. <code>len("admin")</code> dá 5.</li>
<li><b>Métodos úteis:</b> <code>.lower()</code> (minúsculas), <code>.upper()</code>, <code>.strip()</code> (tira espaços das pontas), <code>.split(",")</code> (corta numa lista), <code>.replace("a", "b")</code>, <code>.startswith("http")</code>.</li>
<li><b>f-string:</b> coloca variáveis dentro do texto: <code>f"Usuário {usuario} errou {tentativas} vezes"</code>.</li>
</ul>
<h3>Operadores</h3>
<ul>
<li>Contas: <code>+ - * /</code>, <code>//</code> (divisão inteira), <code>%</code> (resto), <code>**</code> (potência).</li>
<li>Comparar: <code>==</code> (igual), <code>!=</code> (diferente), <code>&gt;</code>, <code>&lt;</code>, <code>&gt;=</code>, <code>&lt;=</code>. O resultado é <code>True</code> ou <code>False</code>.</li>
<li>Combinar: <code>and</code>, <code>or</code>, <code>not</code>. Procurar dentro: <code>"Failed" in linha</code>.</li>
</ul>
<h3>Decidir: if, elif, else</h3>
<pre>if tentativas &gt;= 5:
    print("Bloquear a conta")
elif tentativas &gt;= 3:
    print("Ficar de olho")
else:
    print("Normal")</pre>
<p>Em Python, a <b>indentação</b> (os 4 espaços no começo da linha) não é enfeite: é ela que diz o que está dentro do <code>if</code>. E a linha do <code>if</code> termina com <b>dois-pontos</b>.</p>
<h3>Repetir: for e while</h3>
<pre>ips = ["10.0.0.5", "203.0.113.9", "10.0.0.7"]
for ip in ips:
    if not ip.startswith("10."):
        print("IP de fora:", ip)</pre>
<ul>
<li><code>for</code> passa por cada item de uma lista (ou cada linha de um arquivo).</li>
<li><code>while condição:</code> repete <b>enquanto</b> a condição for verdadeira. Cuidado com o laço infinito.</li>
<li><code>range(5)</code> gera 0, 1, 2, 3, 4.</li>
</ul>
<h3>Funções: um bloco com nome, para reaproveitar</h3>
<pre>def eh_interno(ip):
    return ip.startswith("10.") or ip.startswith("192.168.")

print(eh_interno("10.0.0.5"))    # True</pre>
<p><code>def</code> cria a função, os <b>parâmetros</b> vão entre parênteses e <code>return</code> devolve o resultado. O <code>#</code> começa um <b>comentário</b>: o Python ignora.</p>
<h3>Um programa inteiro: o jogo de adivinhar o número</h3>
<p>O jeito mais fácil de juntar tudo é montar um joguinho em 3 versões. O computador sorteia um número de 1 a 20 e a pessoa tenta adivinhar.</p>
<p><b>Antes de programar, o pseudocódigo</b> (a lógica escrita em português, perto do jeito do código):</p>
<ol>
<li>Se o palpite for menor que 1 ou maior que 20: "fora do intervalo".</li>
<li>Senão, se for menor que o secreto: "muito baixo".</li>
<li>Senão, se for maior que o secreto: "muito alto".</li>
<li>Senão (não é menor nem maior, então é igual): "acertou".</li>
</ol>
<p><b>Versão 1:</b> sorteia e lê o palpite, mas ainda não compara nada.</p>
<pre>import random                    # traz as ferramentas de sorteio

secret = random.randint(1, 20)   # inteiro de 1 a 20 (os dois entram)
tries = 0                        # tentativas até agora
guess = 0                        # 0 nunca é o secreto

print("I'm thinking of a number between 1 and 20")

text = input("Take a guess: ")   # input() SEMPRE devolve texto
guess = int(text)                # converte o texto para número
tries = tries + 1                # soma 1 tentativa (o mesmo que tries += 1)</pre>
<p><b>Versão 2:</b> acrescenta a dica com <code>if / elif / else</code>. Só um dos blocos roda: o primeiro cuja condição for verdadeira.</p>
<pre>if guess &lt; 1 or guess &gt; 20:
    print("That number is out of range. Try again.")
elif guess &lt; secret:
    print("Too low, try again.")
elif guess &gt; secret:
    print("Too high, try again.")
else:
    print("You got it in", tries, "tries!")</pre>
<p>O <code>print</code> com vírgulas junta as partes com um espaço: <code>You got it in 3 tries!</code>. O problema da versão 2: a pessoa só tem <b>uma</b> chance.</p>
<p><b>Versão 3:</b> coloca a leitura e a dica <b>dentro de um <code>while</code></b>, que repete enquanto o palpite for diferente (<code>!=</code>) do secreto:</p>
<pre>while guess != secret:
    text = input("Take a guess: ")
    guess = int(text)
    tries = tries + 1
    if guess &lt; 1 or guess &gt; 20:
        print("That number is out of range. Try again.")
    elif guess &lt; secret:
        print("Too low, try again.")
    elif guess &gt; secret:
        print("Too high, try again.")
    else:
        print("You got it in", tries, "tries!")</pre>
<p>É por isso que <code>guess</code> começa em <b>0</b>: como 0 nunca é o secreto, a condição do <code>while</code> é verdadeira na primeira vez e o laço roda pelo menos uma vez.</p>
<table><tr><th>Secreto = 10, a pessoa digita</th><th>O que acontece</th></tr>
<tr><td>30</td><td>1ª condição verdadeira → "out of range". Continua no laço (30 != 10).</td></tr>
<tr><td>5</td><td>1ª falsa, 2ª verdadeira (5 &lt; 10) → "Too low". Continua.</td></tr>
<tr><td>15</td><td>1ª e 2ª falsas, 3ª verdadeira (15 &gt; 10) → "Too high". Continua.</td></tr>
<tr><td>10</td><td>Todas falsas → <code>else</code>: "You got it in 4 tries!". Agora 10 != 10 é falso e o laço termina.</td></tr></table>
<h3>Juntando tudo: contar falhas num log</h3>
<pre>falhas = {}
with open("auth.log") as arquivo:
    for linha in arquivo:
        if "Failed password" in linha:
            ip = linha.split()[-4]
            falhas[ip] = falhas.get(ip, 0) + 1

for ip, total in falhas.items():
    if total &gt; 10:
        print(f"{ip}: {total} falhas - possível força bruta")</pre>
<p>Lê o arquivo linha por linha, guarda num dicionário quantas falhas cada IP teve e mostra quem passou de 10. É exatamente o que o SIEM faz, só que em grande escala.</p>
<h3>Bibliotecas: não reinvente a roda</h3>
<p><code>import</code> traz código pronto: <code>import base64</code>, <code>import hashlib</code> (hashes), <code>import json</code>, <code>import re</code> (expressões regulares), <code>import requests</code> (chamar APIs, instalado com <code>pip install requests</code>).</p>
<h3>No dia a dia de um SOC</h3>
<ul>
<li><b>Automação:</b> um script consulta 200 IPs no VirusTotal ou AbuseIPDB pela API em vez de você colar um por um.</li>
<li><b>Análise de logs</b> que não cabem no Excel, ou num formato que o SIEM não entende.</li>
<li><b>Decodificar</b> o que o atacante escondeu: <code>base64.b64decode("aGVsbG8=")</code> dá <code>b'hello'</code>.</li>
<li><b>Calcular hash</b> de um arquivo suspeito para procurar na threat intel.</li>
<li>Ferramentas de segurança famosas são feitas em Python (Volatility, Impacket) e os <b>playbooks de SOAR</b> costumam ter passos em Python.</li>
<li>Atenção: atacantes também usam scripts. Um <code>python.exe</code> rodando no notebook do pessoal do financeiro é estranho.</li>
</ul>
<h3>Erros comuns</h3>
<ul>
<li>Esquecer os dois-pontos ou errar a indentação: <code>IndentationError</code>.</li>
<li>Somar texto com número: <code>"5" + 5</code> dá <code>TypeError</code>. Converta com <code>int("5")</code> ou <code>str(5)</code>.</li>
<li>Usar <code>=</code> para comparar dentro do <code>if</code>. Comparar é <code>==</code>.</li>
<li>Esquecer que o índice começa em 0: o primeiro item é <code>lista[0]</code>.</li>
<li>Esquecer que <code>input()</code> sempre devolve <b>string</b>, mesmo que a pessoa digite um número.</li>
<li>Confiar que o usuário vai digitar o que você espera: no jogo, digitar <code>abc</code> faz <code>int("abc")</code> dar <code>ValueError</code> e o programa para. Validar a entrada é o primeiro passo de programa seguro.</li>
<li>Rodar um script baixado da internet sem ler o que ele faz.</li>
</ul>
<h3>Como explicar numa entrevista</h3>
<p><b>Do you know any programming or scripting?</b><br><i>I know the basics of Python: variables, data types like strings, lists and dictionaries, if statements, loops and functions. I can read a script and understand what it does, and I've written small ones, for example to count failed logins per IP in a log file.</i></p>
<p><b>Why is scripting useful for a SOC analyst?</b><br><i>It saves time and avoids mistakes on repetitive tasks, like checking many IPs or hashes against threat intelligence through an API, parsing logs or decoding Base64. It also helps to understand what a malicious script is doing.</i></p>""",
    "chk": [
        "Explicar o que é uma linguagem interpretada",
        "Diferenciar str, int, float, bool, list e dict",
        "Explicar o que é uma string e usar índice, fatia e métodos",
        "Ler um if/elif/else e explicar a indentação",
        "Ler um laço for e uma função com return",
        "Explicar o jogo de adivinhar o número linha por linha",
        "Dizer três usos de Python num SOC",
        "Acertar 10 de 13 no quiz de Python",
    ],
}

JAVASCRIPT = {
    "id": "javascript",
    "n": "JavaScript: o básico",
    "ic": "🟨",
    "tags": ["JS"],
    "st": """<p class="mu">Todo site que você abre roda JavaScript no seu navegador. E muito phishing também: o anexo <code>.html</code> que "abre a página da Microsoft" é JavaScript. Saber ler o básico ajuda a entender o que uma página está fazendo.</p>
<h3>O que é, em uma frase</h3>
<p>JavaScript (JS) é a linguagem que <b>dá comportamento às páginas web</b>. Ela roda <b>dentro do navegador</b> do usuário e também no servidor, com o <b>Node.js</b>. Não tem nada a ver com Java, apesar do nome.</p>
<h3>Comparação do dia a dia</h3>
<p>Uma página é uma casa: o <b>HTML</b> é a estrutura (paredes, portas), o <b>CSS</b> é a decoração (cores, tamanhos) e o <b>JavaScript</b> é a parte elétrica: o que acontece quando você aperta o interruptor.</p>
<h3>Onde testar: o Console do navegador</h3>
<p>Aperte <b>F12</b> (DevTools) e abra a aba <b>Console</b>. Ali você digita JavaScript e vê o resultado. <code>console.log("oi")</code> escreve uma mensagem no Console; é o "print" do JS.</p>
<p>Fora do navegador, o <b>Node.js</b> roda um arquivo JS no terminal: <code>node demo.js</code>.</p>
<h3>Variáveis: let, const e var</h3>
<pre>let tentativas = 3;          // pode mudar depois
const usuario = "j.silva";   // não pode receber outro valor
var antigo = "evite";        // jeito antigo</pre>
<ul>
<li>Use <code>const</code> quando o valor não muda e <code>let</code> quando muda. <code>var</code> é antigo e tem regras confusas.</li>
<li>O <code>;</code> no fim da linha é opcional na maioria dos casos, mas é costume usar. <code>//</code> começa um comentário.</li>
</ul>
<h3>Os tipos de dado</h3>
<table><tr><th>Tipo</th><th>Exemplo</th></tr>
<tr><td><b>string</b> (texto)</td><td><code>"admin"</code>, <code>'admin'</code> ou <code>`Olá ${usuario}`</code></td></tr>
<tr><td><b>number</b> (inteiro ou decimal, é um tipo só)</td><td><code>42</code>, <code>3.14</code></td></tr>
<tr><td><b>boolean</b></td><td><code>true</code>, <code>false</code> (minúsculo)</td></tr>
<tr><td><b>undefined</b></td><td>Variável que ainda não recebeu valor</td></tr>
<tr><td><b>null</b></td><td>"Vazio de propósito"</td></tr>
<tr><td><b>array</b> (lista)</td><td><code>["10.0.0.5", "10.0.0.7"]</code></td></tr>
<tr><td><b>object</b> (chave → valor)</td><td><code>{user: "ana", ip: "10.0.0.5"}</code></td></tr></table>
<p><code>typeof 42</code> mostra <code>"number"</code>. Strings funcionam parecido com Python: <code>s.length</code>, <code>s[0]</code>, <code>s.toLowerCase()</code>, <code>s.includes("http")</code>, <code>s.split(",")</code>.</p>
<h3>== e ===: a pegadinha do JavaScript</h3>
<ul>
<li><code>==</code> compara <b>convertendo o tipo</b> antes: <code>"5" == 5</code> dá <code>true</code>.</li>
<li><code>===</code> compara <b>valor e tipo</b>: <code>"5" === 5</code> dá <code>false</code>.</li>
<li>Use sempre <code>===</code> (e <code>!==</code> para diferente). A conversão automática causa bugs e até falhas de segurança.</li>
<li>Outra surpresa: <code>"5" + 5</code> dá <code>"55"</code> (junta como texto), mas <code>"5" - 5</code> dá <code>0</code>.</li>
</ul>
<h3>Decidir, repetir e funções</h3>
<pre>function ehInterno(ip) {
  return ip.startsWith("10.");
}

const ips = ["10.0.0.5", "203.0.113.9"];
for (const ip of ips) {
  if (!ehInterno(ip)) {
    console.log("IP de fora: " + ip);
  }
}</pre>
<ul>
<li>Em JS os blocos ficam entre <b>chaves <code>{ }</code></b>, não pela indentação como no Python. A condição do <code>if</code> vai entre parênteses.</li>
<li><code>&amp;&amp;</code> é "e", <code>||</code> é "ou", <code>!</code> é "não".</li>
<li>Função curta (arrow function): <code>const dobro = (n) =&gt; n * 2;</code></li>
</ul>
<h3>O jogo de adivinhar o número, agora em JavaScript</h3>
<p>A mesma lógica do tópico de Python, com outra escrita. O sorteio:</p>
<pre>const secret = Math.floor(Math.random() * 20) + 1;</pre>
<ul>
<li><code>Math.random()</code> dá um decimal de 0 até quase 1 (ex.: 0.372).</li>
<li><code>* 20</code> estica para 0 até quase 20 (ex.: 7.44).</li>
<li><code>Math.floor()</code> arredonda para baixo (7.44 vira 7): fica de 0 a 19.</li>
<li><code>+ 1</code> empurra para 1 a 20.</li>
</ul>
<p>O secreto é <code>const</code> porque não muda; <code>tries</code> e <code>guess</code> são <code>let</code> porque mudam a cada palpite. A versão final, sem a parte que prepara a leitura do teclado:</p>
<pre>let tries = 0;
let guess = 0;
console.log("I'm thinking of a number between 1 and 20");

while (guess !== secret) {
  const text = await rl.question("Take a guess: ");  // devolve texto
  guess = parseInt(text, 10);                         // texto → inteiro (base 10)
  tries = tries + 1;

  if (guess &lt; 1 || guess &gt; 20) {
    console.log("That number is out of range. Try again.");
  } else if (guess &lt; secret) {
    console.log("Too low, try again.");
  } else if (guess &gt; secret) {
    console.log("Too high, try again.");
  } else {
    console.log("You got it in", tries, "tries!");
  }
}</pre>
<p>As linhas de preparação (<code>import * as readline ...</code>, <code>rl = readline.createInterface(...)</code>) servem só para ler o teclado no Node.js. O <code>try { ... } finally { rl.close(); }</code> em volta garante que a leitura do teclado é fechada no fim, mesmo se der erro. <code>await</code> quer dizer "espere a pessoa digitar antes de continuar".</p>
<h3>Python × JavaScript: o mesmo programa, palavras diferentes</h3>
<table><tr><th>Ideia</th><th>Python</th><th>JavaScript</th></tr>
<tr><td>Mostrar na tela</td><td><code>print()</code></td><td><code>console.log()</code></td></tr>
<tr><td>Criar variável</td><td><code>tries = 0</code></td><td><code>let tries = 0;</code> (ou <code>const</code>)</td></tr>
<tr><td>Texto → número</td><td><code>int(text)</code></td><td><code>parseInt(text, 10)</code></td></tr>
<tr><td>Sortear de 1 a 20</td><td><code>random.randint(1, 20)</code></td><td><code>Math.floor(Math.random() * 20) + 1</code></td></tr>
<tr><td>Senão se</td><td><code>elif</code></td><td><code>else if</code></td></tr>
<tr><td>Ou / e / não</td><td><code>or</code> / <code>and</code> / <code>not</code></td><td><code>||</code> / <code>&amp;&amp;</code> / <code>!</code></td></tr>
<tr><td>Diferente</td><td><code>!=</code></td><td><code>!==</code></td></tr>
<tr><td>Bloco</td><td>dois-pontos + indentação</td><td>chaves <code>{ }</code></td></tr>
<tr><td>Comentário</td><td><code>#</code></td><td><code>//</code></td></tr></table>
<p><b>Teste curioso:</b> digite <code>abc</code> no jogo em JS. <code>parseInt("abc")</code> dá <code>NaN</code> ("não é um número"), e <b>toda</b> comparação com NaN é falsa. Então nenhum <code>if</code> bate, cai no <code>else</code> e o programa diz "You got it"... e continua pedindo palpites, porque NaN também é diferente do secreto. O Python, no mesmo caso, para com erro. Os dois mostram a mesma lição: <b>nunca confie na entrada do usuário</b>.</p>
<h3>Mexendo na página: o DOM</h3>
<ul>
<li>O <b>DOM</b> é a página vista como uma árvore de elementos que o JS pode ler e alterar.</li>
<li><code>document.getElementById("msg")</code> pega um elemento; <code>.textContent = "Salvo!"</code> troca o texto.</li>
<li><b>Eventos:</b> <code>botao.addEventListener("click", funcao)</code> roda a função quando alguém clica.</li>
<li><code>.innerHTML</code> coloca <b>HTML</b> dentro do elemento. Se o texto veio do usuário, isso abre espaço para <b>XSS</b>. Para texto, use <code>.textContent</code>.</li>
</ul>
<h3>JavaScript e segurança</h3>
<ul>
<li><b>XSS</b> (Cross-Site Scripting): o atacante consegue injetar JavaScript numa página que outras pessoas abrem, e o script roda no navegador delas (rouba sessão, mostra tela falsa). Teste clássico: <code>&lt;script&gt;alert(1)&lt;/script&gt;</code> num campo de busca.</li>
<li><b>Validação no navegador não é segurança:</b> o usuário controla o próprio navegador e pode desligar ou pular o JS. O servidor tem que validar de novo.</li>
<li><b>Código ofuscado:</b> atacantes escondem o JS com <code>eval()</code>, <code>atob()</code> (decodifica Base64), <code>unescape()</code> e textos picados em pedaços. Ver isso num anexo é sinal forte de golpe.</li>
<li>No Windows, arquivos <code>.js</code> soltos são executados pelo <b>wscript.exe</b>: um anexo <code>fatura.js</code> é um programa, não um documento.</li>
</ul>
<h3>No dia a dia de um SOC</h3>
<ul>
<li>Analisar um <b>anexo .html de phishing</b> (num ambiente seguro, como sandbox ou só lendo o código): para onde o formulário manda a senha? Tem <code>atob()</code> escondendo a URL?</li>
<li>Ler alertas do WAF com tentativas de XSS nos logs web: <code>&lt;script&gt;</code>, <code>onerror=</code>, <code>javascript:</code>.</li>
<li>Investigar <code>wscript.exe</code> ou <code>node.exe</code> abrindo processos estranhos no Sysmon/EDR.</li>
<li>Usar o DevTools (aba Network) para ver para onde uma página suspeita se conecta.</li>
</ul>
<h3>Erros comuns</h3>
<ul>
<li>Usar <code>==</code> e se surpreender com <code>"0" == false</code> dando <code>true</code>.</li>
<li>Achar que JavaScript e Java são a mesma coisa.</li>
<li>Confiar em validação feita só no navegador.</li>
<li>Usar <code>innerHTML</code> com texto vindo do usuário.</li>
<li>Abrir um anexo .html suspeito no próprio computador "só para ver".</li>
</ul>
<h3>Como explicar numa entrevista</h3>
<p><b>What is the difference between == and === in JavaScript?</b><br><i>Double equals converts the types before comparing, so the string "5" equals the number 5. Triple equals compares value and type, so they are not equal. Triple equals is safer and is what you should normally use.</i></p>
<p><b>What is cross-site scripting?</b><br><i>XSS is when an attacker manages to inject JavaScript into a page that other users open, so the script runs in their browser. It can steal session cookies or show a fake login form. It is prevented by validating input and encoding output on the server, and with a Content Security Policy.</i></p>""",
    "chk": [
        "Explicar o papel do HTML, do CSS e do JavaScript",
        "Usar o Console do DevTools e o console.log",
        "Diferenciar let, const e var",
        "Comparar o jogo em Python e em JavaScript (elif × else if, or × ||, int × parseInt)",
        "Explicar a diferença entre == e ===",
        "Explicar o que é o DOM e por que innerHTML pode ser perigoso",
        "Explicar XSS e reconhecer JavaScript ofuscado",
        "Acertar 10 de 13 no quiz de JavaScript",
    ],
}

SQL = {
    "id": "sql",
    "n": "Bancos de Dados e SQL",
    "ic": "🗄️",
    "tags": ["SQL"],
    "st": """<p class="mu">Quase todo sistema guarda seus dados num banco: usuários, pedidos, chamados. No suporte você consulta; no SOC você investiga ataques contra ele (SQL injection) e usa linguagens de busca que copiam o jeito do SQL.</p>
<h3>O que é, em uma frase</h3>
<p>Um <b>banco de dados</b> é um lugar organizado para guardar e buscar dados. <b>SQL</b> (Structured Query Language) é a linguagem para <b>perguntar</b> e <b>mexer</b> nesses dados.</p>
<h3>Comparação do dia a dia</h3>
<p>Pense numa <b>planilha</b> do Excel. Cada aba é uma <b>tabela</b>, cada coluna é um <b>campo</b> (nome, e-mail) e cada linha é um <b>registro</b> (uma pessoa). O banco é uma planilha gigante, rápida, que muitos sistemas usam ao mesmo tempo sem bagunçar.</p>
<h3>Começando pelo café</h3>
<p>Um café anota cada pedido num caderno: bebida, preço e horário. Com o tempo, responder "quantos cafés vendemos hoje?" vira ler página por página. No banco, os pedidos ficam numa tabela, e o computador responde em segundos, mesmo com milhares de pedidos.</p>
<ul>
<li>Tabela <code>Orders</code> (pedidos): colunas <code>id, drink, price, time</code>. <b>Cada linha é um pedido.</b></li>
<li>Tabela <code>Menu</code> (cardápio): colunas <code>drink, price</code>.</li>
<li>Uma <b>coluna</b> guarda um tipo de informação (todos os preços). Uma <b>linha</b> guarda tudo sobre um único pedido. Chegou um pedido novo? Mais uma linha. Apagou um pedido? Só aquela linha some.</li>
</ul>
<table><tr><th>Pergunta do dono</th><th>Consulta (query)</th></tr>
<tr><td>Mostre todos os pedidos</td><td><code>SELECT * FROM Orders;</code></td></tr>
<tr><td>Só a bebida e o preço</td><td><code>SELECT drink, price FROM Orders;</code></td></tr>
<tr><td>Só os pedidos de café</td><td><code>SELECT * FROM Orders WHERE drink = 'Coffee';</code></td></tr>
<tr><td>Do mais barato ao mais caro</td><td><code>SELECT * FROM Orders ORDER BY price;</code></td></tr>
<tr><td>Do mais caro ao mais barato</td><td><code>SELECT * FROM Orders ORDER BY price DESC;</code></td></tr>
<tr><td>Cafés, do mais caro ao mais barato</td><td><code>SELECT * FROM Orders WHERE drink = 'Coffee' ORDER BY price DESC;</code></td></tr></table>
<p>Uma consulta com <code>SELECT</code> <b>só lê</b>: não muda nada na tabela. Quem muda são <code>INSERT</code>, <code>UPDATE</code> e <code>DELETE</code>, mais abaixo. A ordem das partes é sempre <b>SELECT → FROM → WHERE → ORDER BY</b>.</p>
<h3>As palavras do banco relacional</h3>
<ul>
<li><b>SGBD</b> (o programa do banco): MySQL, PostgreSQL, Microsoft SQL Server, Oracle, SQLite.</li>
<li><b>Tabela:</b> um assunto (usuarios, logins).</li>
<li><b>Coluna (campo)</b> e <b>linha (registro)</b>.</li>
<li><b>Chave primária (primary key):</b> a coluna que identifica cada linha sem repetir, como o <code>id</code>.</li>
<li><b>Chave estrangeira (foreign key):</b> uma coluna que aponta para a chave de outra tabela, ligando as duas. É o "relacional".</li>
<li><b>NoSQL</b> (MongoDB, por exemplo) guarda documentos parecidos com JSON, sem tabelas fixas.</li>
</ul>
<table><tr><th>id</th><th>usuario</th><th>ip</th><th>resultado</th></tr>
<tr><td>1</td><td>ana</td><td>10.0.0.5</td><td>ok</td></tr>
<tr><td>2</td><td>j.silva</td><td>203.0.113.9</td><td>falha</td></tr>
<tr><td>3</td><td>j.silva</td><td>203.0.113.9</td><td>falha</td></tr></table>
<p class="mu">Tabela <code>logins</code>, usada nos exemplos abaixo.</p>
<h3>Ler dados: SELECT</h3>
<pre>SELECT usuario, ip
FROM logins
WHERE resultado = 'falha'
ORDER BY usuario
LIMIT 10;</pre>
<ul>
<li><code>SELECT</code> escolhe as colunas (<code>*</code> = todas). <code>FROM</code> diz a tabela.</li>
<li><code>WHERE</code> filtra as linhas. Junte condições com <code>AND</code> e <code>OR</code>.</li>
<li>Texto vai entre <b>aspas simples</b>: <code>'falha'</code>.</li>
<li><code>LIKE '%admin%'</code> procura "contém admin" (o <code>%</code> é "qualquer coisa").</li>
<li><code>ORDER BY</code> ordena (<code>DESC</code> = do maior para o menor). <code>LIMIT</code> limita o número de linhas.</li>
<li><code>--</code> começa um comentário até o fim da linha.</li>
</ul>
<h3>Contar e agrupar</h3>
<pre>SELECT ip, COUNT(*) AS falhas
FROM logins
WHERE resultado = 'falha'
GROUP BY ip
ORDER BY falhas DESC;</pre>
<p><code>COUNT</code> conta, <code>GROUP BY</code> junta por campo e <code>HAVING</code> filtra depois de agrupar (<code>HAVING COUNT(*) &gt; 10</code>). Também existem <code>SUM</code>, <code>AVG</code>, <code>MIN</code>, <code>MAX</code>.</p>
<h3>Juntar tabelas: JOIN</h3>
<pre>SELECT l.usuario, u.departamento
FROM logins l
JOIN usuarios u ON u.usuario = l.usuario;</pre>
<p>O <code>JOIN</code> cola as linhas de duas tabelas que combinam na coluna indicada no <code>ON</code>.</p>
<h3>Mudar dados: INSERT, UPDATE, DELETE</h3>
<ul>
<li><code>INSERT INTO usuarios (usuario, departamento) VALUES ('bia', 'RH');</code> cria uma linha.</li>
<li><code>UPDATE usuarios SET departamento = 'TI' WHERE usuario = 'bia';</code> altera.</li>
<li><code>DELETE FROM usuarios WHERE usuario = 'bia';</code> apaga.</li>
<li><b>Sem <code>WHERE</code>, UPDATE e DELETE mexem em TODAS as linhas.</b> Rode antes um SELECT com o mesmo WHERE para ver o que vai mudar.</li>
<li>Para criar e apagar tabelas: <code>CREATE TABLE</code> e <code>DROP TABLE</code>.</li>
</ul>
<h3>SQL injection: o ataque mais famoso contra bancos</h3>
<p>Um site monta a consulta colando o que o usuário digitou:</p>
<pre>SELECT * FROM usuarios WHERE usuario = '<b>[o que foi digitado]</b>' AND senha = '...'</pre>
<p>Se alguém digita <code>admin' --</code>, a consulta vira <code>... WHERE usuario = 'admin' --' AND senha = '...'</code>. O <code>--</code> transforma o resto em comentário e <b>a senha deixa de ser checada</b>. Outro clássico é <code>' OR '1'='1</code>, que deixa a condição sempre verdadeira.</p>
<ul>
<li><b>Como se previne:</b> consultas parametrizadas (<b>prepared statements</b>), em que o que foi digitado é tratado só como dado, nunca como código. Mais: conta do banco com o mínimo de permissão e um WAF na frente.</li>
<li><b>Sinais nos logs web:</b> <code>'</code>, <code>--</code>, <code>OR 1=1</code>, <code>UNION SELECT</code>, <code>SLEEP(</code>, <code>information_schema</code>, muitas vezes codificados na URL (<code>%27</code> é a aspa).</li>
</ul>
<h3>No dia a dia de um SOC</h3>
<ul>
<li>Alerta do WAF com <code>UNION SELECT</code> num parâmetro: foi só tentativa (resposta 403/500) ou a página devolveu dados (200 com resposta grande)?</li>
<li>Consultas de SIEM seguem a mesma lógica: <b>filtrar → contar por campo → ordenar</b>. <code>WHERE</code> vira <code>where</code> no KQL; <code>GROUP BY</code> vira <code>stats count by</code> no SPL e <code>summarize count() by</code> no KQL.</li>
<li>Muitas ferramentas (osquery, alguns EDRs, o próprio Sentinel por baixo) deixam consultar o ambiente com SQL ou algo bem parecido.</li>
<li>Um banco cheio de dados pessoais exposto na internet é incidente e pode envolver a <b>LGPD/GDPR</b>.</li>
<li><b>E se alguém pudesse mudar ou apagar pedidos do café sem permissão?</b> As vendas não fechariam, alguém poderia esconder um desvio de dinheiro e ninguém saberia o que é verdade. Isso fere a <b>integridade</b> (o I da tríade CIA). As defesas: cada pessoa só com a permissão que precisa (quem atende só faz INSERT; quem analisa só SELECT), <b>log de auditoria</b> de quem mudou o quê, e backup para voltar atrás. No SOC, um <code>DELETE</code> ou <code>UPDATE</code> em massa fora do horário, ou feito por uma conta que normalmente só lê, é motivo de alerta.</li>
</ul>
<h3>Erros comuns</h3>
<ul>
<li>Rodar <code>DELETE</code> ou <code>UPDATE</code> sem <code>WHERE</code>.</li>
<li>Usar aspas duplas para texto (em vários bancos, texto é com aspas simples).</li>
<li>Confundir <code>WHERE</code> (filtra linhas antes de agrupar) com <code>HAVING</code> (filtra depois).</li>
<li>Achar que esconder o erro do banco na tela resolve o SQL injection. O que resolve é a consulta parametrizada.</li>
<li>Montar consulta juntando texto digitado pelo usuário.</li>
</ul>
<h3>Como explicar numa entrevista</h3>
<p><b>What is SQL injection and how do you prevent it?</b><br><i>It happens when an application puts user input directly into a SQL query, so the attacker can change the query, for example to bypass a login or read other tables. The main fix is parameterised queries, also called prepared statements, plus least-privilege database accounts and a WAF.</i></p>
<p><b>How would you spot SQL injection attempts in logs?</b><br><i>I'd look at the web server or WAF logs for quotes, comments like double dash, UNION SELECT, OR 1=1 or SLEEP in the parameters, often URL-encoded. Then I'd check the response codes and sizes to see whether it was only an attempt or whether data came back.</i></p>""",
    "chk": [
        "Explicar tabela, coluna, linha, chave primária e chave estrangeira",
        "Escrever um SELECT com WHERE, ORDER BY e LIMIT",
        "Consultar a tabela do café: colunas, filtro e ordem (ASC e DESC)",
        "Contar por campo com COUNT e GROUP BY",
        "Explicar o perigo de UPDATE e DELETE sem WHERE",
        "Explicar SQL injection e como prevenir",
        "Reconhecer sinais de SQL injection num log web",
        "Acertar 10 de 13 no quiz de SQL",
    ],
}

SW_TOPICS = [PYTHON, JAVASCRIPT, SQL]

SW_RESUMOS = {
    "python": [
        "Python é interpretada: o programa python lê o .py e executa linha por linha.",
        "Tipos: str (texto), int, float, bool, list (lista) e dict (chave → valor).",
        "String é sequência de caracteres entre aspas. Índice começa em 0; s[0:3] fatia; .lower(), .split(), .strip().",
        "= guarda valor; == compara. Blocos são definidos pela indentação e o if termina com dois-pontos.",
        "for percorre listas e arquivos; def cria função; return devolve o resultado.",
        "No SOC: automatizar consultas de IPs/hashes por API, analisar logs, decodificar Base64.",
        "Jogo de adivinhar: random.randint sorteia, input + int leem, if/elif/else dá a dica, while guess != secret repete.",
    ],
    "javascript": [
        "HTML = estrutura, CSS = aparência, JavaScript = comportamento. JS roda no navegador e no Node.js.",
        "F12 → Console para testar. console.log() é o print do JS.",
        "const não muda, let muda, var é antigo. Blocos ficam entre { }.",
        "== converte o tipo (\"5\" == 5 é true); === compara valor e tipo. Use ===.",
        "DOM = a página como árvore. innerHTML com texto do usuário abre espaço para XSS; prefira textContent.",
        "Sinais de JS malicioso: eval(), atob(), texto picado e anexos .html ou .js.",
        "Jogo em JS: Math.floor(Math.random()*20)+1, parseInt(text, 10), else if, || e while (guess !== secret). Roda com node arquivo.js.",
    ],
    "sql": [
        "Banco relacional = tabelas com colunas (campos) e linhas (registros), ligadas por chaves.",
        "SELECT colunas FROM tabela WHERE condição ORDER BY campo LIMIT n.",
        "COUNT + GROUP BY conta por campo; HAVING filtra depois de agrupar.",
        "UPDATE e DELETE sem WHERE mudam todas as linhas: teste antes com SELECT.",
        "SQL injection: o texto digitado vira parte da consulta (admin' --, ' OR '1'='1). Previna com prepared statements.",
        "Nos logs, procure aspas, --, UNION SELECT, OR 1=1, SLEEP( e confira código e tamanho da resposta.",
        "SELECT só lê. Ordem: SELECT → FROM → WHERE → ORDER BY (DESC = maior primeiro).",
    ],
}

SW_Q = [
    # ---------------------------------------------------------------- Python
    ("Python", "O que é uma string em Python?",
     ["Uma sequência de caracteres, escrita entre aspas", "Um número com casas decimais", "Uma lista de números inteiros", "Um valor que só pode ser True ou False"],
     "String é o tipo de texto: letras, números, espaços e símbolos, entre aspas simples ou duplas.",
     ["Número decimal é float.", "Lista é list, entre colchetes.", "True e False são do tipo bool."],
     "\"4625\" entre aspas é texto; 4625 sem aspas é número. Para o Python são coisas diferentes.",
     "evento = \"Failed password for root\" guarda o texto inteiro numa variável do tipo str."),
    ("Python", "Se s = \"admin\", o que é s[0]?",
     ["\"a\"", "\"d\"", "\"n\"", "Dá erro, porque o índice começa em 1"],
     "O índice começa em 0: a primeira letra está na posição 0.",
     ["\"d\" está na posição 1.", "\"n\" é o último: s[-1] ou s[4].", "Em Python (e em JS) o índice começa em 0."],
     "Índices negativos contam do fim: s[-1] é a última letra.",
     "linha.split()[0] pega a primeira palavra de uma linha de log."),
    ("Python", "O que acontece em Python com \"5\" + 5?",
     ["Dá erro (TypeError), porque não dá para somar texto com número", "Dá 10", "Dá \"55\"", "Dá 0"],
     "Python não converte o tipo sozinho. É preciso escolher: int(\"5\") + 5 = 10 ou \"5\" + str(5) = \"55\".",
     ["Só daria 10 convertendo o texto para número.", "Esse é o comportamento do JavaScript.", "Nenhuma operação aqui dá 0."],
     "Isso aparece muito com input(), que sempre devolve texto.",
     "idade = int(input(\"Idade: \")) converte o que foi digitado para número."),
    ("Python", "Qual a diferença entre = e == em Python?",
     ["= guarda um valor numa variável; == compara se dois valores são iguais", "São a mesma coisa", "= compara e == guarda", "== só funciona com números"],
     "Um igual atribui; dois iguais perguntam \"é igual?\" e devolvem True ou False.",
     ["Têm funções diferentes.", "É o contrário.", "== compara texto, listas e o que mais for."],
     "Usar = dentro de um if dá erro de sintaxe em Python.",
     "if usuario == \"root\": print(\"login de root\")"),
    ("Python", "O que define quais linhas estão dentro de um if em Python?",
     ["A indentação (os espaços no começo das linhas)", "As chaves { }", "A palavra end no final", "O ponto e vírgula"],
     "Python usa a indentação para formar os blocos, e a linha do if termina com dois-pontos.",
     ["Chaves formam blocos em JavaScript, não em Python.", "end é de outras linguagens, como Ruby.", "Ponto e vírgula não define blocos."],
     "Indentação errada gera IndentationError ou, pior, um programa que faz outra coisa.",
     "if falhas > 10: e, na linha de baixo, alertar() com 4 espaços na frente: alertar() fica dentro do if."),
    ("Python", "Qual tipo de dado guarda pares chave → valor, como {\"user\": \"ana\", \"ip\": \"10.0.0.5\"}?",
     ["dict (dicionário)", "list", "str", "bool"],
     "No dicionário você busca pelo nome da chave: evento[\"ip\"] devolve \"10.0.0.5\".",
     ["Lista guarda itens em ordem, acessados pela posição.", "str é texto.", "bool é só True ou False."],
     "Um evento em JSON vira um dict em Python com json.loads().",
     "falhas[ip] = falhas.get(ip, 0) + 1 conta falhas por IP num dicionário."),
    ("Python", "O que este código mostra?  for ip in [\"10.0.0.5\", \"8.8.8.8\"]: print(ip)",
     ["Os dois IPs, um por linha", "Só o primeiro IP", "Só o último IP", "O número 2"],
     "O for passa por cada item da lista e roda o bloco uma vez para cada um.",
     ["Ele não para no primeiro.", "Ele mostra todos, não só o último.", "Para o tamanho da lista seria len()."],
     "O mesmo for percorre as linhas de um arquivo: for linha in arquivo:",
     "for linha in open(\"auth.log\"): if \"Failed\" in linha: print(linha)"),
    ("Python", "Para que serve o return numa função?",
     ["Devolver um resultado para quem chamou a função", "Repetir a função", "Mostrar um texto na tela", "Encerrar o Python"],
     "A função calcula e devolve; quem chamou pode guardar o resultado numa variável.",
     ["Repetição é com for ou while.", "Mostrar na tela é print().", "Ele só sai da função, não do programa."],
     "Função sem return devolve None.",
     "def eh_interno(ip): return ip.startswith(\"10.\")"),
    ("Python", "Qual o resultado de \"Failed Password\".lower()?",
     ["\"failed password\"", "\"FAILED PASSWORD\"", "\"Failed\"", "15"],
     "lower() devolve o texto todo em minúsculas. Ajuda a comparar sem se preocupar com maiúsculas.",
     ["Maiúsculas é upper().", "Cortar em palavras é split().", "O tamanho seria len()."],
     "Strings não mudam: lower() devolve uma string nova.",
     "if \"failed\" in linha.lower(): pega \"Failed\", \"FAILED\" e \"failed\"."),
    ("Python", "Qual destas é uma tarefa típica de Python num SOC?",
     ["Consultar uma lista de IPs ou hashes na API do VirusTotal automaticamente", "Trocar o toner da impressora", "Substituir o SIEM", "Criar contas no Active Directory à mão"],
     "Python brilha em tarefas repetitivas: chamar APIs, analisar logs, decodificar dados.",
     ["Isso é tarefa física de suporte.", "O script ajuda o SIEM, não o substitui.", "Fazer à mão é justamente o que o script evita."],
     "import requests e import base64 são duas das bibliotecas mais usadas nessas tarefas.",
     "Um script lê 300 hashes de um arquivo e devolve só os marcados como maliciosos."),
    ("Python", "No jogo de adivinhar, o secreto é 10 e a pessoa digita 15. O que aparece?",
     ["Too high, try again.", "Too low, try again.", "That number is out of range. Try again.", "You got it in 1 tries!"],
     "15 está entre 1 e 20 (1ª condição falsa), não é menor que 10 (2ª falsa) e é maior que 10: a 3ª condição é verdadeira.",
     ["Seria se o palpite fosse menor que 10.", "15 está dentro do intervalo de 1 a 20.", "Só acerta quem digita 10."],
     "No if/elif/else, o Python testa as condições em ordem e roda só o primeiro bloco verdadeiro.",
     "Digitar 30 → out of range; 5 → too low; 15 → too high; 10 → you got it."),
    ("Python", "Quando o laço while guess != secret termina?",
     ["Quando o palpite fica igual ao número secreto", "Depois de exatamente 20 tentativas", "Quando o palpite é maior que 20", "Nunca, é um laço infinito"],
     "!= quer dizer \"diferente\". O laço repete enquanto forem diferentes; quando a pessoa acerta, a condição fica falsa e ele para.",
     ["Não há limite de tentativas no código.", "Fora do intervalo só mostra a mensagem e continua.", "Ele termina no acerto."],
     "O while testa a condição antes de cada volta.",
     "Secreto 10: palpites 5, 15, 13, 10 → na 4ª volta 10 != 10 é falso e o laço acaba."),
    ("Python", "Por que o jogo começa com guess = 0?",
     ["Porque 0 nunca é o secreto (1 a 20), então o while roda pelo menos uma vez", "Porque o Python exige que todo número comece em 0", "Para o jogo terminar logo", "Porque 0 é o número secreto"],
     "Se guess começasse igual ao secreto, a condição guess != secret já seria falsa e o jogo nem pediria palpite.",
     ["Variáveis podem começar com qualquer valor.", "É o contrário: garante que o jogo comece.", "O secreto é sorteado de 1 a 20."],
     "Escolher um valor inicial \"impossível\" é um truque comum para entrar num laço.",
     "secret = random.randint(1, 20); guess = 0 → 0 != secret é sempre verdadeiro na primeira vez."),
    # ---------------------------------------------------------------- JavaScript
    ("JS", "Onde o JavaScript de um site normalmente roda?",
     ["No navegador do usuário", "Só no servidor do banco de dados", "Na placa de rede", "Dentro do Excel"],
     "O navegador baixa o JS com a página e executa no computador de quem visita. Com Node.js ele também roda em servidores.",
     ["Bancos de dados usam SQL.", "A placa de rede não executa scripts de páginas.", "O Excel usa VBA e fórmulas."],
     "Por isso validação feita só no navegador não protege nada: o usuário controla o próprio navegador.",
     "F12 → Console mostra os erros e mensagens do JS da página que está aberta."),
    ("JS", "Qual o papel de HTML, CSS e JavaScript numa página?",
     ["HTML é a estrutura, CSS é a aparência, JavaScript é o comportamento", "Os três fazem a mesma coisa", "HTML é o comportamento e JS a aparência", "CSS guarda os dados no banco"],
     "Como uma casa: paredes (HTML), decoração (CSS) e a parte elétrica (JS).",
     ["Cada um tem um papel.", "É o contrário.", "CSS só cuida do visual."],
     "Um anexo .html de phishing usa os três: copia o visual da Microsoft e o JS manda a senha para o golpista.",
     "Clicar num botão e aparecer uma mensagem é JS reagindo a um evento de click."),
    ("JS", "Em JavaScript, quanto dá \"5\" == 5?",
     ["true, porque o == converte o tipo antes de comparar", "false, porque um é texto e outro é número", "Dá erro", "\"55\""],
     "O == faz conversão automática. Já o === compara valor e tipo: \"5\" === 5 é false.",
     ["Isso seria com ===.", "JavaScript não reclama, ele converte.", "\"55\" é o resultado de \"5\" + 5."],
     "Use sempre === e !== para evitar surpresas.",
     "\"0\" == false também dá true, o que já causou falhas de login em sistemas mal escritos."),
    ("JS", "Qual a diferença entre const e let?",
     ["const não pode receber outro valor depois; let pode", "let é para texto e const para números", "const é mais antigo que let", "Não há diferença"],
     "Use const quando o valor não muda e let quando muda. var é o jeito antigo.",
     ["Os dois aceitam qualquer tipo.", "Os dois vieram juntos; o antigo é var.", "const impede reatribuir."],
     "Num array com const, ainda dá para adicionar itens; o que não dá é apontar a variável para outro array.",
     "let tentativas = 0; tentativas++; funciona. const usuario = \"ana\"; usuario = \"bia\"; dá erro."),
    ("JS", "Como os blocos (o que está dentro de um if ou de uma função) são marcados em JavaScript?",
     ["Com chaves { }", "Com indentação, como em Python", "Com a palavra end", "Com aspas"],
     "Em JS as chaves definem o bloco. A indentação ajuda a ler, mas não muda o significado.",
     ["Isso é regra do Python.", "end não é usado em JS.", "Aspas marcam strings."],
     "A condição do if vai entre parênteses: if (falhas > 10) { ... }",
     "function ehInterno(ip) { return ip.startsWith(\"10.\"); }"),
    ("JS", "Para que serve o console.log()?",
     ["Escrever uma mensagem no Console do navegador (F12)", "Gravar no log de eventos do Windows", "Enviar um e-mail", "Salvar um arquivo no disco"],
     "É o \"print\" do JavaScript, muito usado para testar e depurar.",
     ["O log do Windows é outra coisa (Event Viewer).", "JS não manda e-mail sozinho.", "Ele só mostra a mensagem no Console."],
     "Na aba Console você também pode digitar JS e ver o resultado na hora.",
     "console.log(typeof 42) mostra \"number\"."),
    ("JS", "Por que usar innerHTML com texto digitado pelo usuário é perigoso?",
     ["Porque o texto vira HTML e pode carregar um script (XSS)", "Porque deixa a página mais lenta", "Porque apaga o banco de dados", "Porque não funciona no celular"],
     "Se o usuário digitar uma tag com script, ela é interpretada. Para mostrar texto, use textContent.",
     ["O problema é segurança, não velocidade.", "Isso seria SQL injection, no servidor.", "Funciona em qualquer navegador."],
     "XSS é uma das falhas mais comuns em aplicações web (OWASP Top 10, em Injection).",
     "Comentário com <img src=x onerror=alert(1)> executando o alert é sinal de XSS."),
    ("JS", "O que é XSS (Cross-Site Scripting)?",
     ["Injetar JavaScript numa página para que rode no navegador de outras pessoas", "Derrubar um site com muitos acessos", "Adivinhar senhas por força bruta", "Ler o banco de dados com comandos SQL"],
     "O script roda com a sessão da vítima: pode roubar cookies ou mostrar uma tela de login falsa.",
     ["Isso é DoS/DDoS.", "Isso é força bruta.", "Isso é SQL injection."],
     "Previne-se validando a entrada, codificando a saída no servidor e com Content Security Policy.",
     "Log do WAF: GET /busca?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E (é <script>alert(1) codificado na URL) → tentativa de XSS."),
    ("JS", "Num anexo .html de phishing, qual destes trechos é o sinal mais forte de código escondido?",
     ["eval(atob(\"ZG9jdW1lbnQu...\"))", "console.log(\"ok\")", "document.title = \"Login\"", "let x = 1;"],
     "atob() decodifica Base64 e eval() executa o resultado: é o jeito clássico de esconder o que o script faz.",
     ["console.log só mostra uma mensagem.", "Trocar o título é comum.", "Uma variável simples não esconde nada."],
     "Analise sem abrir o arquivo no seu PC: leia o código ou use uma sandbox.",
     "Decodificar o Base64 revela a URL para onde a senha digitada é enviada."),
    ("JS", "Por que a validação de um formulário feita só em JavaScript não garante segurança?",
     ["Porque o usuário controla o navegador e pode pular ou desligar o JS", "Porque o JavaScript não sabe comparar textos", "Porque o JS só roda no servidor", "Porque o navegador apaga o formulário"],
     "Validar no navegador melhora a experiência, mas o servidor precisa validar de novo.",
     ["JS compara textos normalmente.", "No site, ele roda no navegador.", "O formulário não some."],
     "Com o DevTools ou uma ferramenta como o Burp, dá para mandar qualquer coisa direto ao servidor.",
     "O campo aceita só números no navegador, mas a requisição enviada à mão leva ' OR 1=1 --."),
    ("JS", "Que valores Math.floor(Math.random() * 20) + 1 pode gerar?",
     ["Inteiros de 1 a 20", "Decimais entre 0 e 1", "Inteiros de 0 a 20", "Inteiros de 1 a 21"],
     "random dá 0 até quase 1; * 20 vira 0 até quase 20; floor arredonda para baixo (0 a 19); + 1 empurra para 1 a 20.",
     ["Isso é só o Math.random().", "Sem o + 1 seria de 0 a 19, e o 20 nunca sai.", "Math.random() nunca chega a 1, então 21 é impossível."],
     "É o equivalente ao random.randint(1, 20) do Python.",
     "Math.random() = 0.372 → 7.44 → 7 → 8."),
    ("JS", "Para que serve parseInt(text, 10) no jogo?",
     ["Converter o texto digitado num número inteiro, na base 10", "Mostrar o número na tela", "Sortear um número de 1 a 10", "Limitar a 10 tentativas"],
     "rl.question() devolve texto. parseInt transforma em número; o 10 diz que é base decimal.",
     ["Mostrar é console.log().", "Sortear é Math.random().", "O 10 é a base numérica, não um limite."],
     "Se o texto não for número, parseInt devolve NaN (Not a Number).",
     "parseInt(\"15\", 10) → 15. parseInt(\"abc\", 10) → NaN."),
    ("JS", "Como se escreve \"ou\" e \"diferente\" em JavaScript?",
     ["|| e !==", "or e !=", "&& e ===", "| e <>"],
     "|| é \"ou\" e !== é \"diferente\" (sem converter o tipo).",
     ["or e != são do Python (!= também existe em JS, mas converte o tipo).", "&& é \"e\" e === é \"igual\".", "<> é \"diferente\" em SQL, não em JS."],
     "No jogo: if (guess < 1 || guess > 20) e while (guess !== secret).",
     "Python: if guess < 1 or guess > 20:  →  JS: if (guess < 1 || guess > 20) {"),
    # ---------------------------------------------------------------- SQL
    ("SQL", "Num banco de dados relacional, o que é uma chave primária?",
     ["A coluna que identifica cada linha sem repetir, como o id", "A senha do administrador do banco", "A primeira linha da tabela", "Uma coluna que pode ter valores repetidos à vontade"],
     "Cada registro tem um valor único na chave primária. Outras tabelas apontam para ela pela chave estrangeira.",
     ["Senha não tem relação com chave primária.", "Posição da linha não importa.", "Chave primária não repete."],
     "A ligação entre tabelas por chaves é o que faz o banco ser \"relacional\".",
     "usuarios.id = 7 e chamados.usuario_id = 7 ligam o chamado ao usuário."),
    ("SQL", "Qual consulta traz só os logins com falha?",
     ["SELECT * FROM logins WHERE resultado = 'falha';", "SELECT falha FROM logins;", "DELETE FROM logins WHERE resultado = 'falha';", "UPDATE logins SET resultado = 'falha';"],
     "SELECT lê, FROM diz a tabela e WHERE filtra as linhas.",
     ["Isso pediria uma coluna chamada falha.", "DELETE apagaria as linhas.", "UPDATE mudaria todas as linhas para falha."],
     "Texto vai entre aspas simples em SQL.",
     "SELECT usuario, ip FROM logins WHERE resultado = 'falha' ORDER BY usuario;"),
    ("SQL", "O que faz COUNT(*) com GROUP BY ip?",
     ["Conta quantas linhas existem para cada IP", "Apaga os IPs repetidos", "Mostra só o primeiro IP", "Ordena os IPs em ordem alfabética"],
     "GROUP BY junta as linhas com o mesmo IP e COUNT conta cada grupo.",
     ["Nada é apagado num SELECT.", "Para isso seria LIMIT 1.", "Ordenar é ORDER BY."],
     "É o mesmo que stats count by src_ip no SPL e summarize count() by IpAddress no KQL.",
     "SELECT ip, COUNT(*) FROM logins WHERE resultado = 'falha' GROUP BY ip ORDER BY 2 DESC;"),
    ("SQL", "O que acontece com DELETE FROM usuarios; (sem WHERE)?",
     ["Apaga todas as linhas da tabela usuarios", "Não faz nada, porque falta o WHERE", "Apaga só a primeira linha", "Apaga a tabela e o banco inteiro"],
     "Sem WHERE, a condição vale para todas as linhas. O mesmo vale para UPDATE.",
     ["O banco executa sem reclamar.", "Não existe esse limite automático.", "A tabela continua existindo, vazia (apagar a tabela é DROP TABLE)."],
     "Boa prática: rodar antes um SELECT com o mesmo WHERE para ver o que será afetado.",
     "SELECT * FROM usuarios WHERE usuario = 'bia'; depois DELETE FROM usuarios WHERE usuario = 'bia';"),
    ("SQL", "Para que serve o % em WHERE usuario LIKE '%admin%'?",
     ["Representa \"qualquer coisa\": acha usuários que contêm admin", "Calcula uma porcentagem", "Comenta o resto da linha", "Separa duas consultas"],
     "LIKE com % busca por padrão: '%admin%' acha admin, sysadmin, admin2...",
     ["Não há conta aqui.", "Comentário é --.", "Quem separa consultas é o ;."],
     "'admin%' acha o que começa com admin; '%admin' o que termina.",
     "SELECT usuario FROM contas WHERE usuario LIKE '%svc%'; lista contas de serviço."),
    ("SQL", "O que é SQL injection?",
     ["Quando o texto digitado pelo usuário vira parte do comando SQL e muda a consulta", "Um backup do banco de dados", "Um vírus que infecta o HD", "Um jeito de acelerar consultas"],
     "A aplicação cola a entrada na consulta. O atacante digita SQL e o banco executa.",
     ["Backup é outra coisa.", "É um ataque à aplicação, não um vírus de disco.", "Não tem relação com desempenho."],
     "Pode permitir entrar sem senha, ler outras tabelas ou até apagar dados.",
     "Digitar admin' -- no login comenta o resto da consulta e pula a checagem da senha."),
    ("SQL", "Qual é a principal defesa contra SQL injection?",
     ["Consultas parametrizadas (prepared statements)", "Esconder as mensagens de erro do banco", "Trocar MySQL por PostgreSQL", "Colocar o banco num servidor mais rápido"],
     "Com parâmetros, o que foi digitado é sempre tratado como dado, nunca como parte do comando.",
     ["Esconder o erro só dificulta; a falha continua lá.", "Todos os bancos são vulneráveis se a aplicação montar a consulta errado.", "Velocidade não muda nada."],
     "Somam-se: conta do banco com o mínimo de permissão e um WAF na frente.",
     "cursor.execute(\"SELECT * FROM usuarios WHERE usuario = %s\", (nome,))"),
    ("SQL", "Qual destes trechos num log web indica tentativa de SQL injection?",
     ["?id=1 UNION SELECT usuario, senha FROM usuarios", "?id=15", "?pagina=contato", "?busca=notebook"],
     "UNION SELECT tenta grudar o resultado de outra consulta na resposta da página.",
     ["Um id numérico normal.", "Um parâmetro comum.", "Uma busca comum."],
     "Outros sinais: ', --, OR 1=1, SLEEP(, information_schema, muitas vezes codificados (%27 é a aspa).",
     "Depois confira o código e o tamanho da resposta: 200 com resposta grande pode significar que funcionou."),
    ("SQL", "Qual a diferença entre WHERE e HAVING?",
     ["WHERE filtra as linhas antes de agrupar; HAVING filtra os grupos depois do GROUP BY", "São iguais", "HAVING só funciona com texto", "WHERE só funciona com números"],
     "Para filtrar pelo resultado de COUNT, use HAVING.",
     ["Filtram em momentos diferentes.", "HAVING funciona com qualquer resultado de agrupamento.", "WHERE funciona com qualquer tipo."],
     "Ordem lógica: FROM → WHERE → GROUP BY → HAVING → SELECT → ORDER BY.",
     "... GROUP BY ip HAVING COUNT(*) > 10; mostra só os IPs com mais de 10 falhas."),
    ("SQL", "Por que saber SQL ajuda a usar um SIEM?",
     ["Porque as consultas seguem a mesma lógica: filtrar, contar por campo e ordenar", "Porque todo SIEM usa SQL puro", "Porque o SIEM apaga os logs com SQL", "Não ajuda em nada"],
     "SPL e KQL têm outra sintaxe, mas as ideias são as do SQL: where, count by, sort.",
     ["Splunk usa SPL e Sentinel usa KQL.", "SIEM guarda logs para investigar.", "A lógica é muito parecida."],
     "WHERE ≈ where (KQL) / search (SPL). GROUP BY ≈ summarize by / stats by. ORDER BY ≈ sort.",
     "SQL: SELECT ip, COUNT(*) ... GROUP BY ip  →  KQL: | summarize count() by IpAddress"),
    ("SQL", "Qual consulta mostra só a bebida e o preço de todos os pedidos?",
     ["SELECT drink, price FROM Orders;", "SELECT * FROM Orders;", "SELECT Orders FROM drink, price;", "SELECT drink, price WHERE Orders;"],
     "Depois do SELECT vêm as colunas que você quer; depois do FROM, a tabela.",
     ["O * traz todas as colunas.", "A ordem está trocada: colunas no SELECT, tabela no FROM.", "Falta o FROM; WHERE serve para filtrar."],
     "Escolher só as colunas necessárias deixa o resultado mais fácil de ler.",
     "Tabela Orders (id, drink, price, time) → só drink e price."),
    ("SQL", "Qual consulta mostra os pedidos de Coffee, do mais caro para o mais barato?",
     ["SELECT * FROM Orders WHERE drink = 'Coffee' ORDER BY price DESC;", "SELECT * FROM Orders ORDER BY price WHERE drink = 'Coffee';", "SELECT * FROM Orders WHERE drink = 'Coffee' ORDER BY price;", "SELECT Coffee FROM Orders DESC;"],
     "Primeiro filtra (WHERE), depois ordena (ORDER BY). DESC = do maior para o menor.",
     ["O WHERE vem antes do ORDER BY.", "Sem DESC a ordem é do mais barato para o mais caro.", "Coffee é um valor da coluna drink, não uma coluna."],
     "Ordem das partes: SELECT → FROM → WHERE → ORDER BY.",
     "No café da sala, essa consulta devolve 10 pedidos de Coffee."),
    ("SQL", "O que acontece com os dados da tabela quando você roda um SELECT?",
     ["Nada: o SELECT só lê e mostra o resultado", "As linhas mostradas são apagadas", "A tabela é ordenada para sempre", "Uma cópia da tabela é criada no banco"],
     "Consulta com SELECT não muda nada. Quem muda dados são INSERT, UPDATE e DELETE.",
     ["Apagar é DELETE.", "ORDER BY só ordena o resultado mostrado.", "Nenhuma tabela nova é criada."],
     "Por isso dá para treinar SELECT à vontade sem medo de estragar os dados.",
     "SELECT * FROM Orders ORDER BY price DESC; mostra ordenado, mas a tabela continua igual."),
]
