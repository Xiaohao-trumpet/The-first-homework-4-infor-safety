.PHONY: setup test gui cli brute ascii clean

setup:
	conda env create -f environment.yml

test:
	conda run -n infor_safety pytest -q --cov=src/sdes --cov-report=term-missing

gui:
	conda run -n infor_safety python -m sdes.gui

cli:
	conda run -n infor_safety python -m sdes.cli --help

brute:
	conda run -n infor_safety python -m sdes.cli brute --pair 11010111:11101000 --workers 4

ascii:
	conda run -n infor_safety python -c "from sdes.ascii_mode import encrypt_text, decrypt_text; key='1010000010'; text=b'Hello'; enc=encrypt_text(text, key); print(f'Original: {text}'); print(f'Encrypted: {enc}'); print(f'Decrypted: {decrypt_text(enc, key)}')"

clean:
	conda env remove -n infor_safety -y
