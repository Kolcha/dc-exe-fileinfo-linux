#include "SymbolsWidget.h"
#include "analysis/BinaryAnalyzer.h"
#include <QAbstractTableModel>
#include <QSortFilterProxyModel>
#include <QTableView>
#include <QComboBox>
#include <QLineEdit>
#include <QCheckBox>
#include <QLabel>
#include <QHeaderView>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QMenu>
#include <QApplication>
#include <QClipboard>
#include <map>
#include <set>
namespace fileinfo {
namespace {
enum Column { SymbolName, Type, Binding, Version, Address, Size, Category, Source, Member, ColumnCount };
QString q(const std::string& s){return QString::fromUtf8(s.data(),s.size());}
QString categoryLabel(const QString& category) {
    if(category=="All") return "🗂️ All";
    if(category=="Exported") return "📤 Exported";
    if(category=="Public") return "🌐 Public";
    if(category=="Internal") return "🔒 Internal";
    if(category=="Imported") return "📥 Imported";
    if(category=="Undefined") return "❓ Undefined";
    return category;
}
class Model final : public QAbstractTableModel {
public:
    using QAbstractTableModel::QAbstractTableModel;
    SymbolAnalysisResult result;
    bool demangle=true;
    int rowCount(const QModelIndex& p={}) const override {return p.isValid()?0:result.symbols.size();}
    int columnCount(const QModelIndex& ={}) const override{return ColumnCount;}
    QVariant headerData(int s,Qt::Orientation o,int role) const override {static const char* names[]={"Symbol","Type","Binding","Version","Address","Size","Category","Source","Member"}; return role==Qt::DisplayRole && o==Qt::Horizontal?QVariant((result.fileKind==SymbolFileKind::Archive || result.fileKind==SymbolFileKind::Relocatable) && s==Address?"Value":names[s]):QVariant();}
    QVariant data(const QModelIndex& i,int role) const override {
        if(!i.isValid()) return {};
        const auto& s=result.symbols[i.row()];
        if(role==Qt::UserRole+1) return q(s.category);
        if(role==Qt::UserRole+2) return q(s.originalName)+"\n"+q(s.demangledName)+"\n"+q(s.memberName);
        if(role==Qt::UserRole+3) return q(s.originalName);
        if(role==Qt::ToolTipRole) return q(s.originalName)+"\nVisibility: "+q(s.visibility)+ (s.memberName.empty()?QString():"\nMember: "+q(s.memberName)+" (offset "+QString::number(s.memberOffset)+")");
        if(role!=Qt::DisplayRole && role!=Qt::UserRole) return {};
        switch(i.column()) {case Member:return q(s.memberName); case SymbolName:return q(demangle?s.demangledName:s.originalName); case Type:return q(s.type); case Binding:return q(s.binding); case Version:return (s.imported || s.version.empty()?QString():s.defaultVersion?QString("@@"):QString("@"))+q(s.version); case Address: return role==Qt::UserRole?QVariant::fromValue<qulonglong>(s.value):QVariant("0x"+QString::number(s.value,16)); case Size:return QVariant::fromValue<qulonglong>(s.size); case Category:return role==Qt::DisplayRole?categoryLabel(q(s.category)):q(s.category); case Source:return q(s.source); } return {};
    }
    void refresh(){beginResetModel();endResetModel();}
};
class Proxy final : public QSortFilterProxyModel {
public:
    using QSortFilterProxyModel::QSortFilterProxyModel;
    QString category; QString query;
    bool filterAcceptsRow(int row,const QModelIndex& p) const override {auto i=sourceModel()->index(row,0,p); return (category.isEmpty() || i.data(Qt::UserRole+1).toString()==category) && i.data(Qt::UserRole+2).toString().contains(query,Qt::CaseInsensitive);}
    void refresh(){invalidate();}
};
}
class SymbolsWidget::Impl {
public:
    struct Summary { bool version{}; std::set<std::string> sources; };
    std::map<QString, Summary> summaries;
    void summarize() {
        summaries.clear();
        for (const auto& symbol : model->result.symbols) {
            for (const auto& key : {QString(), q(symbol.category)}) {
                auto& summary=summaries[key];
                summary.version |= !symbol.version.empty();
                summary.sources.insert(symbol.source);
            }
        }
    }
    void updateColumns() {
        const auto& summary=summaries[proxy->category];
        const bool imported=proxy->category=="Imported";
        table->setColumnHidden(Version,!summary.version);
        table->setColumnHidden(Address,imported);
        table->setColumnHidden(Size,imported);
        table->setColumnHidden(Category,!proxy->category.isEmpty());
        table->setColumnHidden(Source,summary.sources.size()<2);
        table->setColumnHidden(Member,model->result.fileKind!=SymbolFileKind::Archive);
        auto* header=table->horizontalHeader();
        if (header->sortIndicatorSection()>=0 && table->isColumnHidden(header->sortIndicatorSection()))
            table->sortByColumn(SymbolName,Qt::AscendingOrder);
    }
    Model* model; Proxy* proxy; QTableView* table; QComboBox* direction; QLineEdit* search; QCheckBox* demangle; QLabel* count; QLabel* warning;
};
SymbolsWidget::SymbolsWidget(QWidget* parent):QWidget(parent),impl_(new Impl) {
    // Keep the small non-QObject holder tied to this widget's lifetime.
    connect(this,&QObject::destroyed,[p=impl_]{delete p;});
    auto& w=*impl_; auto* layout=new QVBoxLayout(this); auto* controls=new QHBoxLayout;
    w.direction=new QComboBox(this); for(const auto* category : {"All","Exported","Public","Internal","Imported"}) w.direction->addItem(categoryLabel(category),QString(category)=="All"?QString():QString(category)); w.search=new QLineEdit(this); w.search->setPlaceholderText("Filter symbol names"); w.demangle=new QCheckBox("Demangle",this); w.demangle->setChecked(true);
    controls->addWidget(w.direction); controls->addWidget(w.search,1); controls->addWidget(w.demangle); layout->addLayout(controls);
    w.warning=new QLabel(this); w.warning->setTextFormat(Qt::PlainText); w.warning->setWordWrap(true); layout->addWidget(w.warning);
    w.model=new Model(this); w.proxy=new Proxy(this); w.proxy->setSourceModel(w.model); w.proxy->setSortRole(Qt::UserRole); w.proxy->setSortCaseSensitivity(Qt::CaseInsensitive);
    w.table=new QTableView(this); w.table->setModel(w.proxy); w.table->verticalHeader()->hide(); w.table->setSortingEnabled(true); w.table->sortByColumn(0,Qt::AscendingOrder); w.table->setSelectionBehavior(QAbstractItemView::SelectRows); w.table->setSelectionMode(QAbstractItemView::ExtendedSelection); w.table->setEditTriggers(QAbstractItemView::NoEditTriggers); w.table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive); w.table->setColumnWidth(0,420); layout->addWidget(w.table);
    w.count=new QLabel(this); layout->addWidget(w.count);
    auto update=[this]{auto&w=*impl_; w.count->setText(QString("%1 symbols shown / %2 total%3").arg(w.proxy->rowCount()).arg(w.model->rowCount()).arg(w.model->rowCount()?"":" — No symbols"));};
    connect(w.direction,&QComboBox::currentIndexChanged,this,[this,update](int i){auto&w=*impl_; w.proxy->category=w.direction->itemData(i).toString(); w.proxy->refresh(); w.updateColumns(); update();});
    connect(w.search,&QLineEdit::textChanged,this,[this,update](const QString& s){impl_->proxy->query=s; impl_->proxy->refresh(); update();});
    connect(w.demangle,&QCheckBox::toggled,this,[this](bool b){impl_->model->demangle=b; impl_->model->refresh();});
    w.table->setContextMenuPolicy(Qt::CustomContextMenu); connect(w.table,&QWidget::customContextMenuRequested,this,[this](const QPoint& p){auto&w=*impl_; auto i=w.table->indexAt(p); if(i.isValid() && !w.table->selectionModel()->isSelected(i)) w.table->setCurrentIndex(i); QMenu menu(this); auto* copy=menu.addAction("Copy original symbol names"); if(menu.exec(w.table->viewport()->mapToGlobal(p))==copy){QStringList names; for(auto i:w.table->selectionModel()->selectedRows()) names<<i.data(Qt::UserRole+3).toString(); QApplication::clipboard()->setText(names.join('\n'));}});
}
void SymbolsWidget::reset(const fs::path& path){path_=path; loaded_=false; auto&w=*impl_; w.model->result={}; w.model->refresh(); w.direction->setItemText(4,categoryLabel(archiveKind(path)!=0?"Undefined":"Imported")); w.summarize(); w.search->clear(); w.direction->setCurrentIndex(0); w.demangle->setChecked(true); w.warning->clear(); w.warning->setToolTip({}); w.count->clear(); w.table->clearSelection(); w.table->sortByColumn(SymbolName,Qt::AscendingOrder); w.updateColumns();}
void SymbolsWidget::populate(){if(loaded_) return; loaded_=true; auto&w=*impl_; w.model->result=analyzeSymbols(path_); w.model->refresh(); w.direction->setItemText(4,categoryLabel(w.model->result.fileKind==SymbolFileKind::Archive?"Undefined":"Imported")); w.summarize(); w.updateColumns(); QStringList diagnostics; for(auto& d:w.model->result.diagnostics) diagnostics<<q(d.message); w.warning->setText(diagnostics.empty()?"":"⚠ Symbol analysis has diagnostics. Hover for details."); w.warning->setToolTip(diagnostics.join('\n')); w.count->setText(QString("%1 symbols shown / %2 total%3").arg(w.proxy->rowCount()).arg(w.model->rowCount()).arg(w.model->rowCount()?"":" — No symbols"));}
}
