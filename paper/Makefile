TARGET = witnessed_lease_paper

all: $(TARGET).pdf

$(TARGET).pdf: main.tex references.bib
	pdflatex -interaction=nonstopmode -jobname=$(TARGET) main.tex
	bibtex $(TARGET)
	pdflatex -interaction=nonstopmode -jobname=$(TARGET) main.tex
	pdflatex -interaction=nonstopmode -jobname=$(TARGET) main.tex

clean:
	rm -f $(TARGET).aux $(TARGET).bbl $(TARGET).blg $(TARGET).log $(TARGET).out $(TARGET).fls $(TARGET).fdb_latexmk

.PHONY: all clean
