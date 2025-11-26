"""Simple CLI entrypoint for the Hill/OBE cipher demo.

Run examples:
  python main.py encrypt "HELLO WORLD" mypassword
  python main.py decrypt <ciphertext> mypassword
"""

import sys
from cipher import hill_encrypt, hill_decrypt


def usage():
	print("Usage: python main.py <encrypt|decrypt> <text> <password>")
	sys.exit(1)


def main():
	if len(sys.argv) < 4:
		usage()
	mode = sys.argv[1].lower()
	text = sys.argv[2]
	password = sys.argv[3]
	if mode == "encrypt":
		cipher_text, key = hill_encrypt(text, password)
		print("Ciphertext:", cipher_text)
		print("Key matrix (mod 26):")
		for row in key:
			print(row)
	elif mode == "decrypt":
		plain_text, key = hill_decrypt(text, password)
		print("Plaintext:", plain_text)
		print("Key matrix (mod 26):")
		for row in key:
			print(row)
	else:
		usage()


if __name__ == "__main__":
	main()

