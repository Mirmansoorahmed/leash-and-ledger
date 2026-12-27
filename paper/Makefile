TARGET = witnessed_lease_paper
ANON_TARGET = witnessed_lease_anonymous

all: $(TARGET).pdf

$(TARGET).pdf: main.tex references.bib
	pdflatex -interaction=nonstopmode -jobname=$(TARGET) main.tex
	bibtex $(TARGET)
	pdflatex -interaction=nonstopmode -jobname=$(TARGET) main.tex
	pdflatex -interaction=nonstopmode -jobname=$(TARGET) main.tex

anonymous: $(ANON_TARGET).pdf

$(ANON_TARGET).pdf: main.tex references.bib
	pdflatex -interaction=nonstopmode -jobname=$(ANON_TARGET) '\def\anonymousmode{}\input{main.tex}'
	bibtex $(ANON_TARGET)
	pdflatex -interaction=nonstopmode -jobname=$(ANON_TARGET) '\def\anonymousmode{}\input{main.tex}'
	pdflatex -interaction=nonstopmode -jobname=$(ANON_TARGET) '\def\anonymousmode{}\input{main.tex}'

both: $(TARGET).pdf $(ANON_TARGET).pdf

clean:
	rm -f $(TARGET).aux $(TARGET).bbl $(TARGET).blg $(TARGET).log $(TARGET).out $(TARGET).fls $(TARGET).fdb_latexmk 	      $(ANON_TARGET).aux $(ANON_TARGET).bbl $(ANON_TARGET).blg $(ANON_TARGET).log $(ANON_TARGET).out $(ANON_TARGET).fls $(ANON_TARGET).fdb_latexmk

.PHONY: all anonymous both clean
