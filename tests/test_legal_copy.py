import pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]
def test_decided_l1b_l5a_copy():
    t = (ROOT / 'docs' / 'LEGAL-TERMS-PRIVACY.md').read_text().lower()
    for s in ['arshad khalil redd','sole proprietor','personally liable','dbprecept.us','governing law and venue are intentionally not chosen','counsel-filtered','every operator power, disclosed','designed pq-safe/recoverable, unaudited','on-device only','explicit consent','must not be retained','must not be put on-chain','minimum data','encrypted','export and delete rights','l6, l7, l8, l9, l10, l11, and l12 remain open']:
        assert s in t, s
