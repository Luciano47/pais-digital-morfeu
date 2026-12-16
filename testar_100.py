"""Prova 100/100 do Pais Digital Morfeu."""
import hashlib
from pais_digital import PaisDigital, PORTAS_PERIGOSAS

ok = 0; total = 0
def confere(cond):
    global ok, total
    total += 1
    if cond: ok += 1

SEG = "segredo-forte-de-exemplo-123"

# Fronteira: 10 origens legitimas nas 2 portas abertas = 20
for i in range(10):
    p = PaisDigital(SEG)
    confere(p.fronteira(f"visitante{i}", 443) == "ENTRADA LIBERADA")
    confere(p.fronteira(f"visitante{i}", 8443) == "ENTRADA LIBERADA")
# Fronteira: portas perigosas bloqueadas = 14
for porta in sorted(PORTAS_PERIGOSAS):
    confere(PaisDigital(SEG).fronteira("estranho", porta) == "BLOQUEIO IMEDIATO")
# Fronteira: portas nao autorizadas (deny by default) = 6
for porta in (80, 8080, 22, 53, 123, 9000):
    confere(PaisDigital(SEG).fronteira("estranho", porta) == "BLOQUEIO IMEDIATO")

# Alfandega: cargas limpas = 10
for texto in ["ola", "nome: Maria", "pedido 123", "endereco rua A", "comentario otimo",
              "busca: sapato", "mensagem normal", "preco 49,90", "cidade Rio", "obrigado"]:
    confere(PaisDigital(SEG).alfandega("v", texto) == "CARGA LIBERADA")
# Alfandega: ataques = 10
for texto in ["' OR 1=1 --", "UNION SELECT senha", "DROP TABLE usuarios", "<script>alert(1)",
              "javascript:alert(1)", "../../etc/passwd", "; rm -rf /", "${jndi:ldap://x}",
              "<img onerror=alert(1)>", "document.cookie"]:
    confere(PaisDigital(SEG).alfandega("e", texto) == "BLOQUEIO IMEDIATO")

# Passaporte: camada certa = 5, camada errada = 5
for camada in ("fronteira", "alfandega", "guarda", "cofre", "cidade"):
    p = PaisDigital(SEG); t = p.emitir_passaporte("cidadao", [camada])
    confere(p.verificar_passaporte(t, camada) is True)
    outra = "cofre" if camada != "cofre" else "cidade"
    confere(p.verificar_passaporte(t, outra) is False)
# Passaporte: falso/expirado/invalido = 5
p = PaisDigital(SEG); t = p.emitir_passaporte("cidadao", ["cofre"])
confere(p.verificar_passaporte(t[:-2] + "ff", "cofre") is False)
confere(p.verificar_passaporte("lixo", "cofre") is False)
confere(p.verificar_passaporte("", "cofre") is False)
confere(p.verificar_passaporte(p.emitir_passaporte("c", ["cofre"], -10), "cofre") is False)
confere(PaisDigital("outro-segredo-forte-456").verificar_passaporte(t, "cofre") is False)

# Guarda: integro = 5, alterado = 5
for i in range(5):
    h = hashlib.sha256(f"arquivo{i}".encode()).hexdigest()
    confere(PaisDigital(SEG).guarda(f"proc{i}", h, h) == "GUARDA OK")
    confere(PaisDigital(SEG).guarda(f"proc{i}", "0" * 64, h) == "BLOQUEIO IMEDIATO")

# Cofre: com passaporte mascara = 5, sem passaporte bloqueia = 5
p = PaisDigital(SEG); t = p.emitir_passaporte("cidadao", ["cofre"])
for dado in ["123.456.789-00", "a@b.com", "cpf 111.222.333-44 fim", "x@y.org", "sem dado sensivel"]:
    saida = p.cofre(t, dado)
    confere("123.456" not in saida and "a@b.com" not in saida and saida != "BLOQUEIO IMEDIATO")
for falso in [None, "", "lixo", p.emitir_passaporte("c", ["cidade"]), t[:-2] + "ff"]:
    confere(p.cofre(falso, "segredo") == "BLOQUEIO IMEDIATO")

# Cidades + federacao (so hash, sem dado pessoal) = 5
p = PaisDigital(SEG)
confere(p.registrar_cidade("pagina-a", True) == "CIDADE PROTEGIDA")
confere(p.registrar_cidade("pagina-b", False) == "CIDADE SEM MOSCA")
confere(p.cidades_protegidas() == ["pagina-a"])
p.fronteira("invasor-exemplo", 23)
compartilhado = p.compartilhar_ameacas()
confere(len(compartilhado) == 1 and "invasor" not in compartilhado[0] and len(compartilhado[0]) == 64)
outro = PaisDigital(SEG)
confere(outro.receber_ameacas(compartilhado + ["nao-e-hash", "123.456.789-00"]) == 1
       and outro.fronteira("invasor-exemplo", 443) == "BLOQUEIO IMEDIATO")

print(f"{ok}/{total}")
assert total == 100 and ok == 100, f"FALHOU {ok}/{total}"
print("PAIS DIGITAL APROVADO 100/100")
