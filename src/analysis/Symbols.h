#pragma once
#include "BinaryTypes.h"
namespace fileinfo {
struct Symbol {
    std::string originalName, demangledName, type, binding, visibility, version;
    std::string memberName;
    std::uint64_t memberOffset{};
    bool imported{}, defaultVersion{};
    std::string category, source="Dynamic";
    std::uint64_t value{}, size{};
    std::uint32_t symbolIndex{}, sectionIndex{};
};
enum class SymbolFileKind { Unknown, Archive, Relocatable, Linked };
struct SymbolAnalysisResult {
    SymbolFileKind fileKind=SymbolFileKind::Unknown;
    std::vector<Symbol> symbols;
    std::vector<Diagnostic> diagnostics;
    AnalysisStatus status=AnalysisStatus::Complete;
};
SymbolAnalysisResult analyzeSymbols(const fs::path& path);
}
