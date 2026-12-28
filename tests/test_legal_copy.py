import pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]
def test_decided_l1b_l5a_copy():
    t = (ROOT / 'docs' / 'LEGAL-TERMS-PRIVACY.md').read_text().lower()
    for s in ['arshad khalil redd','sole proprietor','personally liable','dbprecept.us','governing law and venue are intentionally not chosen','counsel-filtered','every operator power, disclosed','designed pq-safe/recoverable, unaudited','on-device only','explicit consent','must not be retained','must not be put on-chain','minimum data','encrypted','export and delete rights','L6 (DMCA) is held pending the Tim repository/direct ruling', 'uploader is solely liable', 'does not scan', 'valid legal process only', '$0.45/GB/year', 'rounded up to the nearest MB', '$0.01 minimum', 'no refunds', 'Taxes are included', 'Renewal changes are prospective only', 'exact claim only', 'software only', 'no custody', 'no yield', 'no token sale', 'counsel opinion is for later', 'plain source scrutiny', 'ESTP9 is separate', 'Bounded operations', 'withdraw and export remain available']:
        assert s in t, s
