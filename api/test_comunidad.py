"""Pruebas de los avisos compartidos (python -m unittest test_comunidad)."""
import os
import tempfile
import unittest

import escudobit_comunidad as c

DIA = 86400
A, B, C_, D = ("a" * 32, "b" * 32, "c" * 32, "d" * 32)


class ComunidadTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "comunidad.json")
        self.prot = c.Protected({"correos.es", "bbva.es", "elpais.com"})
        self.com = c.Community(self.path, threshold=3, protected=self.prot)

    def report(self, dev, dominio=None, huella=None, voto="estafa", now=1000.0):
        data = {"id": dev, "voto": voto}
        if dominio is not None:
            data["dominio"] = dominio
        if huella is not None:
            data["huella"] = huella
        return c.handle_report(self.com, data, now)

    def test_tres_moviles_en_24h_bloquean(self):
        self.report(A, "correos-pago.top")
        self.report(B, "correos-pago.top")
        self.assertEqual(self.com.listed(1000)[0], [])
        code, _, changed = self.report(C_, "www.Correos-Pago.top")
        self.assertEqual(code, 200)
        self.assertTrue(changed)
        self.assertEqual(self.com.listed(1000)[0], ["correos-pago.top"])

    def test_el_mismo_movil_no_cuenta_dos_veces(self):
        for _ in range(5):
            self.report(A, "estafa.top")
        self.assertEqual(self.com.listed(1000)[0], [])

    def test_votos_separados_mas_de_un_dia_no_bastan(self):
        self.report(A, "estafa.top", now=0)
        self.report(B, "estafa.top", now=DIA * 2)
        self.report(C_, "estafa.top", now=DIA * 4)
        self.assertEqual(self.com.listed(DIA * 4)[0], [])

    def test_caduca_a_los_15_dias(self):
        for dev in (A, B, C_):
            self.report(dev, "estafa.top", now=0)
        self.assertEqual(self.com.listed(DIA * 14)[0], ["estafa.top"])
        self.assertEqual(self.com.listed(DIA * 15)[0], [])

    def test_las_oficiales_nunca(self):
        for dom in ("correos.es", "seguimiento.correos.es", "es", "gob.es"):
            for dev in (A, B, C_):
                self.report(dev, dom)
        for dom in ("agenciatributaria.gob.es", "web.app", "bbva.es"):
            for dev in (A, B, C_):
                self.report(dev, dom)
        self.assertEqual(self.com.listed(1000)[0], [])
        # Una página concreta de una plataforma sí.
        for dev in (A, B, C_):
            self.report(dev, "correos-pago.web.app")
        self.assertEqual(self.com.listed(1000)[0], ["correos-pago.web.app"])

    def test_una_web_que_pasa_a_oficial_deja_de_bloquearse(self):
        for dev in (A, B, C_):
            self.report(dev, "tienda-nueva.es")
        self.assertEqual(self.com.listed(1000)[0], ["tienda-nueva.es"])
        self.prot.set({"tienda-nueva.es"})
        self.assertEqual(self.com.listed(1000)[0], [])

    def test_votos_de_verdad_lo_quitan(self):
        for dev in (A, B, C_):
            self.report(dev, "dudosa.com")
        self.report(D, "dudosa.com", voto="real")
        self.report("e" * 32, "dudosa.com", voto="real")
        self.assertEqual(self.com.listed(1000)[0], [])

    def test_cambiar_de_opinion_sustituye_el_voto(self):
        for dev in (A, B, C_):
            self.report(dev, "x-estafa.com")
        self.report(A, "x-estafa.com", voto="real")
        # 2 «estafa» y 1 «real»: no llega a más del doble.
        self.assertEqual(self.com.listed(1000)[0], [])

    def test_huellas(self):
        h = "0123456789abcdef0123456789abcdef"
        for dev in (A, B, C_):
            self.report(dev, huella=h)
        self.assertEqual(self.com.listed(1000), ([], [h]))

    def test_peticiones_no_validas(self):
        self.assertEqual(self.report("corto", "a.com")[0], 400)
        self.assertEqual(self.report(A, "no es web")[0], 400)
        self.assertEqual(self.report(A, huella="XYZ")[0], 400)
        self.assertEqual(c.handle_report(self.com, {"id": A, "voto": "quizas"})[0], 400)
        self.assertEqual(c.handle_report(self.com, ["lista"])[0], 400)

    def test_se_guarda_y_no_se_guarda_el_id(self):
        for dev in (A, B, C_):
            self.report(dev, "guardada.top")
        texto = open(self.path, encoding="utf-8").read()
        self.assertNotIn(A, texto)
        otra = c.Community(self.path, threshold=3, protected=self.prot)
        self.assertEqual(otra.listed(1000)[0], ["guardada.top"])

    def test_limpieza(self):
        self.report(A, "vieja.top", now=0)
        self.com.prune(DIA * 20)
        self.assertEqual(self.com.items, {})

    def test_listas_publicadas(self):
        self.assertTrue(c.render_adguard(["a.top"]).startswith("! Avisos de la comunidad de TuEscudo\n||a.top^\n"))
        self.assertIn("[webs]\na.top\n[huellas]\nff\n", c.render_app(["a.top"], ["ff"]))

    def test_lee_lista_blanca(self):
        txt = "[official]\ncorreos.es|Correos\n[brands]\ncorreos|Correos\n[popular]\nwww.elpais.com|El País\n"
        self.assertEqual(c.parse_whitelist(txt), {"correos.es", "elpais.com"})

    def test_limite(self):
        w = c.Window(2, 60)
        self.assertTrue(w.allow("x", 0))
        self.assertTrue(w.allow("x", 1))
        self.assertFalse(w.allow("x", 2))
        self.assertTrue(w.allow("x", 61))


if __name__ == "__main__":
    unittest.main()
