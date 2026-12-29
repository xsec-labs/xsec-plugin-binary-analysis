/* A function whose decompiled form is easy to recognise. */
int xsec_smoke(int value) { return value * 1337 + 7; }

int main(int argc, char **argv) {
    (void)argv;
    return xsec_smoke(argc);
}
