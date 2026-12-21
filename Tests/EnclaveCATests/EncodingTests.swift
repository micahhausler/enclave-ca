import Testing

@testable import EnclaveCA

@Test func printableEscapesControlCharacters() {
    #expect(printable("CN=x\r\ny\u{1b}[31m\u{202e}\u{2028}") == #"CN=x\r\ny\u{1B}[31m\u{202E}\u{2028}"#)
    #expect(printable(#"CN="some-host", café \ 日本"#) == #"CN="some-host", café \ 日本"#)
    #expect(printable("a\tb\u{7f}\u{9b}") == #"a\tb\u{7F}\u{009B}"#)
}
