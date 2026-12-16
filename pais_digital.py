"""Pais Digital Morfeu - subcamadas da internet como um pais protegido.

Ideia: cada site/servidor que instala vira um "pais" com fronteira, alfandega,
guarda, cofre e cidades (paginas). Aberto (MIT): qualquer pagina entra com o
codigo da Mosca, e os paises ajudam a internet inteira trocando SOMENTE hashes
de ameaca - nunca dados pessoais, nunca entrando no site dos outros.

Defensivo/educacional: protege o que e seu, com permissao do dono.
Mosca de Seguranca sempre ativa.
"""
import hashlib, hmac, json, re, time
from mosca_seguranca import MoscaSeguranca

CAMADAS = ("fronteira", "alfandega", "guarda", "cofre", "cidade")
PORTAS_ABERTAS = {443, 8443}
PORTAS_PERIGOSAS = {21, 23, 25, 110, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 6379, 27017}
PADROES_ATAQUE = [
    r"or\s+1\s*=\s*1", r"union\s+select", r"drop\s+table", r"<script",
    r"javascript:", r"\.\./\.\./", r";\s*rm\s+-rf", r"\$\{jndi:",
    r"onerror\s*=", r"document\.cookie",
]

class PaisDigital:
    def __init__(self, segredo, nome="meu-pais"):
        if not segredo or len(str(segredo)) < 16:
            raise ValueError("segredo precisa ter 16+ caracteres")
        self._segredo = str(segredo).encode()
        self.nome = nome
        self.mosca = MoscaSeguranca()          # sempre ativa
        self._bloqueados = set()               # hashes de ameaca
        self._cidades = {}                     # pagina -> tem mosca
        self._alertas = []

    # --- passaporte: quem pode entrar em cada camada ---
    def emitir_passaporte(self, cidadao, camadas, validade_seg=3600):
        camadas = [c for c in camadas if c in CAMADAS]
        if not cidadao or not camadas:
            return None
        corpo = {"c": str(cidadao), "camadas": camadas, "exp": int(time.time()) + validade_seg}
        bruto = json.dumps(corpo, sort_keys=True).encode()
        assinatura = hmac.new(self._segredo, bruto, hashlib.sha256).hexdigest()
        return bruto.hex() + "." + assinatura

    def verificar_passaporte(self, passaporte, camada):
        try:
            bruto_hex, assinatura = str(passaporte).split(".", 1)
            bruto = bytes.fromhex(bruto_hex)
        except Exception:
            return False
        esperada = hmac.new(self._segredo, bruto, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(assinatura, esperada):
            self._alertar("passaporte falso")
            return False
        corpo = json.loads(bruto)
        if corpo["exp"] < time.time():
            return False
        return camada in corpo["camadas"]

    # --- fronteira: rede/portas (deny by default) ---
    def fronteira(self, origem, porta):
        if self._hash(origem) in self._bloqueados:
            return self._bloquear(origem, "fronteira: ameaca conhecida")
        if porta in PORTAS_PERIGOSAS:
            return self._bloquear(origem, f"fronteira: porta bloqueada {porta}")
        if porta not in PORTAS_ABERTAS:
            return self._bloquear(origem, f"fronteira: porta nao autorizada {porta}")
        if self.mosca.vigiar(origem, "entrada fronteira normal"):
            return "BLOQUEIO IMEDIATO"
        return "ENTRADA LIBERADA"

    # --- alfandega: o que entra de dados ---
    def alfandega(self, origem, carga):
        texto = str(carga)
        if len(texto) > 10000:
            return self._bloquear(origem, "alfandega: carga grande demais")
        baixo = texto.lower()
        for padrao in PADROES_ATAQUE:
            if re.search(padrao, baixo):
                return self._bloquear(origem, "alfandega: ataque detectado")
        return "CARGA LIBERADA"

    # --- guarda: servidor/processo integro ---
    def guarda(self, processo, hash_atual, hash_oficial):
        if not processo or not hash_oficial:
            return "BLOQUEIO IMEDIATO"
        if not hmac.compare_digest(str(hash_atual), str(hash_oficial)):
            return self._bloquear(processo, "guarda: arquivo alterado invasao")
        return "GUARDA OK"

    # --- cofre: banco/dados sensiveis so com passaporte da camada ---
    def cofre(self, passaporte, dado):
        if not self.verificar_passaporte(passaporte, "cofre"):
            return "BLOQUEIO IMEDIATO"
        texto = str(dado)
        texto = re.sub(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b", "***.***.***-**", texto)  # CPF
        texto = re.sub(r"([\w.]+)@([\w.]+)", r"***@\2", texto)                    # e-mail
        return texto

    # --- cidades: paginas com a Mosca instalada pelo dono ---
    def registrar_cidade(self, pagina, tem_mosca):
        self._cidades[str(pagina)] = bool(tem_mosca)
        return "CIDADE PROTEGIDA" if tem_mosca else "CIDADE SEM MOSCA"

    def cidades_protegidas(self):
        return sorted(p for p, m in self._cidades.items() if m)

    # --- federacao: ajudar a internet inteira so com hashes ---
    @staticmethod
    def _hash(valor):
        return hashlib.sha256(str(valor).encode()).hexdigest()

    def compartilhar_ameacas(self):
        """So hashes saem do pais. Nenhum dado pessoal."""
        return sorted(self._bloqueados)

    def receber_ameacas(self, hashes):
        aceitos = 0
        for h in hashes or []:
            if isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h):
                self._bloqueados.add(h); aceitos += 1
        return aceitos

    def _bloquear(self, origem, motivo):
        self._bloqueados.add(self._hash(origem))
        self._alertar(motivo)
        self.mosca.vigiar(origem, motivo + " invasao")
        return "BLOQUEIO IMEDIATO"

    def _alertar(self, motivo):
        self._alertas.append({"pais": self.nome, "motivo": motivo, "quando": int(time.time())})

    def alertas(self):
        return list(self._alertas)

if __name__ == "__main__":
    pais = PaisDigital("segredo-forte-de-exemplo-123", "brasil-digital")
    cidadao = pais.emitir_passaporte("luciano", ["fronteira", "cofre"])
    print(pais.fronteira("visitante", 443))
    print(pais.fronteira("estranho", 23))
    print(pais.alfandega("visitante", "ola, tudo bem?"))
    print(pais.alfandega("estranho", "' OR 1=1 --"))
    print(pais.cofre(cidadao, "contato teste@exemplo.com"))
    print(pais.registrar_cidade("minha-pagina", True))
    print("ameacas compartilhadas (so hash):", pais.compartilhar_ameacas())

class Enxame:
    def __init__(self,n=1000): self.moscas=n
    def vigiar(self): return f"{self.moscas} moscas vigiando o pais"
