# País Digital Morfeu 🌍🛡️

As subcamadas da internet como um **país protegido**: cada site ou servidor que
instala vira um país com fronteira, alfândega, guarda, cofre e cidades — e
ajuda a **internet inteira**, porque o código é aberto e os países trocam
**só hashes de ameaça** (nenhum dado pessoal sai, ninguém entra no site dos
outros sem permissão do dono).

## As camadas

- **Fronteira** (rede/portas): só 443/8443 abertas; porta perigosa ou não
  autorizada = bloqueio imediato (deny by default).
- **Alfândega** (dados que entram): SQL injection, XSS, path traversal e
  outros ataques são barrados na entrada.
- **Guarda** (servidor/processo): arquivo alterado (hash diferente do oficial)
  = bloqueio.
- **Cofre** (banco/dados): só com **passaporte** assinado (HMAC) da camada
  cofre; CPF e e-mail saem mascarados.
- **Cidades** (páginas): página com a Mosca instalada pelo dono fica protegida.
- **Federação**: países compartilham hashes de ameaça; um invasor bloqueado
  num país já chega bloqueado no outro — sem expor ninguém.
- **Mosca de Segurança sempre ativa** em todas as camadas.

## Rodar (Linux / Python 3)

```bash
python3 pais_digital.py
python3 testar_100.py        # prova 100/100
python3 testar_mosca_100.py  # Mosca 100/100
```

Demo no navegador: `index.html`.

## Aberto para estudantes e universidades

Estudantes e universidades podem usar, estudar e melhorar este projeto em
aulas e trabalhos, sob a licença MIT. Issues e pull requests são bem-vindos.

## Licença

MIT — Copyright (c) 2026 Luciano Alves Bucci. Defensivo/educacional: protege
sistemas próprios, com permissão do dono; não invade nem controla sistemas
de terceiros.
