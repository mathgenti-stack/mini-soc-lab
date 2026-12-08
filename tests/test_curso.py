"""The course page (estudar.html) and its sources in curso/: new topics, quiz, path and look."""
import importlib.util
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "estudar.html").read_text(encoding="utf-8")


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "curso" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    import sys
    sys.path.insert(0, str(ROOT / "curso"))
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(ROOT / "curso"))
    return module


def test_building_again_changes_nothing():
    """estudar.html is up to date with curso/ (run `python curso/montar.py` after editing the sources)."""
    montar = load("montar")
    assert montar.build(PAGE) == PAGE


def test_course_text_cannot_close_the_script_tag():
    """A literal </script> inside a topic or quiz string would end the page's script early and break the course."""
    assert PAGE.lower().count("</script>") == 2


def test_every_topic_is_on_the_path_once():
    topics = load("topicos_novos")
    top = PAGE[PAGE.index("\nconst TOP=[\n"):]
    top = top[:top.index("\n];")]
    ids = re.findall(r'^\{id:"([\w-]+)",', top, re.M)
    on_path = [i for m in topics.TRILHA for i in m["ids"]]
    assert sorted(on_path) == sorted(set(on_path)), "a topic appears twice on the path"
    assert set(on_path) == set(ids), set(ids) ^ set(on_path)


def test_new_topics_follow_the_course_template():
    topics = load("topicos_novos")
    quiz = load("quiz_novo")
    for t in topics.NEW_TOPICS:
        assert "No dia a dia de um SOC" in t["st"] or "No dia a dia de um Service Desk" in t["st"], t["id"]
        for section in ("Erros comuns", "Como explicar numa entrevista"):
            assert section in t["st"], (t["id"], section)
        assert 6 <= len(t["chk"]) <= 9, t["id"]
        assert sum(q[0] in t["tags"] for q in quiz.Q) >= 10, t["id"]
        assert t["id"] in topics.RESUMOS


def test_every_topic_has_the_soc_and_interview_sections():
    for tid, body in re.findall(r'^\{id:"([\w-]+)",.*?st:(`.*?`|".*?(?<!\\)")\}', PAGE, re.M | re.S):
        assert "Como explicar numa entrevista" in body, tid


def test_no_study_diary_left():
    """The page is a course for other people, not the author's notes on the rooms they were taking."""
    for text in ("Em breve", "Próxima sala", "A página segue as tarefas da sala", "Task 1 ·", "Na sala, você",
                 "Exemplo da sala", "candidatura ou um ajuste no CV", "trilha Pre Security da TryHackMe"):
        assert text not in PAGE, text


def test_learner_path_pieces_are_wired():
    for code in ("function trilha()", "function nextStep(t)", "function openTopic(t,tab)", 'class="steps"',
                 "function welcome()", 'id="hcont"', 'id="qback"'):
        assert code in PAGE, code


def test_ticket_queue_is_wired():
    """The Service Desk ticket queue (menu Chamados): view, menu button, tickets and the practice step of topics."""
    chamados = load("chamados")
    for code in ('<button data-t="9">', '<div id="v9" class="hide">', "if(n==9)rSd();", "function rSd()",
                 "function tkStart(t)", "lc=pratCount(t)", "FILA[t.id]?sdPrat(t)", '{id:"sd",ic:"🎧"'):
        assert code in PAGE, code
    assert len(chamados.TICKETS) >= 12
    assert {1, 2, 3} == {t["nivel"] for t in chamados.TICKETS}
    # every Service Desk topic has tickets to practise
    for topic in ("sd", "atend", "trouble", "contas"):
        assert any(topic in t["topicos"] for t in chamados.TICKETS), topic


def test_soc_cases_are_a_queue_of_their_own():
    """The SOC cases (curso/casos_soc.py) share the ticket engine, under a "SOC" switch in the queue."""
    chamados = load("chamados")
    soc = [t for t in chamados.TICKETS if t.get("fila") == "soc"]
    assert len(soc) >= 4 and all(t["triagem"]["cat"] == "Segurança" for t in soc)
    assert any("falso positivo" in t["diag"]["ops"][0].lower() for t in soc)  # not every alert is an attack
    for code in ('data-q="soc"', "function tkQ(t)", "Seu turno no SOC", "TKQ=tkQ(t)"):
        assert code in PAGE, code


def test_review_today_collects_what_to_train():
    """Today shows a "Revisar hoje" card: open quiz misses, interview answers marked "Preciso treinar", low tickets."""
    for code in ("function revCard()", "nudgeCard()+revCard()", "revBind();", "function missOpen(i)",
                 "S.fix[id]=1", "if(S.fix)delete S.fix[id]", "filter(missOpen)", "last[x.id] === 0", "!tkOk(t.id)"):
        assert code in PAGE, code


def test_path_has_two_phases():
    topics = load("topicos_novos")
    phases = [m for m in topics.TRILHA if m.get("f")]
    assert [m["f"].split(" ·")[0] for m in phases] == ["Fase 1", "Fase 2"]
    assert topics.TRILHA[0] is phases[0]
    first = [i for m in topics.TRILHA[:topics.TRILHA.index(phases[1])] for i in m["ids"]]
    assert {"sd", "atend", "trouble", "contas"} <= set(first) and "soc" not in first



def test_interview_simulation_is_wired():
    """The interview view (v10) reads the topics' interview sections; HR questions come from curso/."""
    rh = load("entrevista_rh").RH
    assert len({q["id"] for q in rh}) == len(rh) >= 3
    assert all(q["q"] in PAGE for q in rh)
    for piece in ('<div id="v10" class="hide"></div>', 'data-t="10"', "function rEnt()", "if(n==10)rEnt()",
                  "function entBank()", "entCard(t)", 'rateCard("topico:"', "nudgeCard()"):
        assert piece in PAGE, piece
    # every topic still has an interview question the simulation can pick up
    assert PAGE.count("Como explicar numa entrevista</h3>") >= 25


def test_account_and_feedback_reachable_on_a_phone():
    """On a phone the floating buttons give way to the "Mais" menu and a button in the header."""
    conta = (ROOT / "conta.js").read_text(encoding="utf-8")
    assert 'id="shacc"' in PAGE and 'id="shfb"' in PAGE
    assert "window.soclabAccount" in conta and "sc-hchip" in conta
    assert "grid-template-columns:repeat(6,1fr)" in PAGE  # six buttons in the bottom bar fit on one row


def test_site_address_opens_the_course():
    """The bare site address goes to the course; the course's lab links always carry ?lang=, so they stay in the lab."""
    index = (ROOT / "index.html").read_text(encoding="utf-8")
    assert 'if (!location.search) location.replace("estudar.html"' in index
    lab_links = re.findall(r'href="\./([^"]*)"', PAGE)
    assert lab_links and all(link.startswith("?lang=") for link in lab_links), lab_links
