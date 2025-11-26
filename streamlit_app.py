import streamlit as st
from cipher import hill_encrypt, hill_decrypt, derive_key_matrix

st.set_page_config(page_title="Hill / OBE Matrix Cipher", page_icon="🔐", layout="centered")

st.title("🔐 Hill / OBE Matrix Cipher")

mode = st.radio("Mode", ["Encrypt", "Decrypt"], horizontal=True)
text = st.text_area("Input Text", placeholder="Enter plaintext or ciphertext here...")
password = st.text_input("Password / Key", type="password")

col1, col2 = st.columns(2)
with col1:
    show_key = st.checkbox("Show Key Matrix", value=True)
with col2:
    show_vectors = st.checkbox("Show Numeric Vectors")

result = ""
key_matrix = None
if st.button("Run"):
    if not password:
        st.error("Password required")
    else:
        try:
            if mode == "Encrypt":
                result, key_matrix = hill_encrypt(text, password)
            else:
                result, key_matrix = hill_decrypt(text, password)
        except Exception as e:
            st.error(f"Error: {e}")

if result:
    st.subheader("Result")
    st.code(result)
    if st.download_button("Download Result", result, file_name="cipher.txt"):
        st.toast("Downloaded", icon="✅")

if key_matrix and show_key:
    st.subheader("Key Matrix (mod 26)")
    st.table(key_matrix)

if show_vectors and result:
    from cipher import _clean_text, _text_to_numbers  # internal use
    cleaned_input = _clean_text(text)
    cleaned_output = _clean_text(result)
    st.subheader("Vectors")
    st.write("Input blocks:")
    block_size = len(key_matrix)
    nums_in = _text_to_numbers(cleaned_input)
    nums_out = _text_to_numbers(cleaned_output)
    in_blocks = [nums_in[i:i+block_size] for i in range(0, len(nums_in), block_size)]
    out_blocks = [nums_out[i:i+block_size] for i in range(0, len(nums_out), block_size)]
    st.write(in_blocks)
    st.write("Output blocks:")
    st.write(out_blocks)
