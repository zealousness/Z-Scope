import pytest

from zscope.core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator


@pytest.mark.parametrize(
    "acquisition, release, mismatch",
    [
        ('FILE *fp = fopen(path, "r");', "free(fp);", True),
        ('DIR *d = opendir(".");', "fclose(d);", True),
        ('FILE *fp = fopen(path, "r");', "fclose(fp);", False),
        ('DIR *d = opendir(".");', "closedir(d);", False),
    ],
)
@pytest.mark.parametrize("separator", [" ", "\n"])
def test_release_must_match_the_acquired_family(acquisition, release, mismatch, separator):
    code = f"void f(const char *path) {{\n{acquisition}{separator}{release}\n}}"
    issues = ClangAstCfgCandidateGenerator().generate_issues("f", code, "unit.c")
    matching = [i for i in issues if i["rule"].endswith(".resource_family_release_mismatch")]
    assert len(matching) == int(mismatch)
