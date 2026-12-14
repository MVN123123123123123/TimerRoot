package com.kpgc.timerroot;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.text.Layout;
import android.util.TypedValue;
import android.widget.TextView;

/**
 * The app title: a rounded face inflated at draw time, with a light rim around
 * a darker body. That is the Pixel clock look, but built from an OFL font
 * (Sour Gummy) plus two strokes, so no system font is copied into the APK.
 *
 * The "inflate" amount follows the text size, like a variable weight axis:
 * bigger type gets a thicker body and rim.
 */
final class AppTitleView extends TextView {

    /** Light icy body of the pal, the rim colour. */
    static final int LIGHT_BLUE = 0xFFB7E3FA;
    /** Blue of the ears and markings, the body colour. */
    static final int BODY_BLUE = 0xFF609AD6;

    /** Extra body thickness, as a fraction of the text size. */
    private static final float INFLATE = 0.03f;
    /** Rim thickness, as a fraction of the text size. */
    private static final float RIM = 0.045f;
    /** Gap between glyphs, as a fraction of the text size; keeps the rim from
     *  gluing neighbours and from eating the counters of e, o, a and b. */
    private static final float TRACK = 0.012f;
    /** Sour Gummy weight. The face tops out at 900, where the eye of e closes. */
    private static final int WEIGHT = 750;

    private static Typeface face;

    private final Paint rimPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
    private final Paint bodyPaint = new Paint(Paint.ANTI_ALIAS_FLAG);

    AppTitleView(Context context) {
        super(context);
        setTypeface(typeface(context));
        rimPaint.setStyle(Paint.Style.STROKE);
        rimPaint.setStrokeJoin(Paint.Join.ROUND);
        rimPaint.setStrokeCap(Paint.Cap.ROUND);
        rimPaint.setColor(LIGHT_BLUE);
        bodyPaint.setStyle(Paint.Style.FILL_AND_STROKE);
        bodyPaint.setStrokeJoin(Paint.Join.ROUND);
        bodyPaint.setStrokeCap(Paint.Cap.ROUND);
        bodyPaint.setColor(BODY_BLUE);
    }

    static Typeface typeface(Context context) {
        if (face == null) {
            try {
                face = new Typeface.Builder(context.getAssets(),
                        "fonts/SourGummy.ttf")
                        .setFontVariationSettings("'wght' " + WEIGHT)
                        .build();
            } catch (Exception e) {
                // Never let a missing asset cost the user the title.
                face = Typeface.create("sans-serif-black", Typeface.BOLD);
            }
        }
        return face;
    }

    @Override
    public void setTextSize(int unit, float size) {
        super.setTextSize(unit, size);
        syncPadding();
    }

    @Override
    public void setTextSize(float size) {
        super.setTextSize(size);
        syncPadding();
    }

    /** Room for the strokes, which are drawn outside the glyph outlines. */
    private void syncPadding() {
        float pad = getTextSize() * (INFLATE / 2f + RIM) + 1f;
        int px = Math.round(pad);
        if (getPaddingLeft() != px || getPaddingTop() != px
                || getPaddingRight() != px || getPaddingBottom() != px) {
            setPadding(px, px, px, px);
        }
    }

    /** Glyph tracking widens the run past the layout's own measurement. */
    @Override
    protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
        super.onMeasure(widthMeasureSpec, heightMeasureSpec);
        if (MeasureSpec.getMode(widthMeasureSpec) != MeasureSpec.EXACTLY) {
            CharSequence text = getText();
            int count = text == null ? 0 : text.length();
            int extra = Math.round(getTextSize() * TRACK * Math.max(0, count - 1));
            setMeasuredDimension(getMeasuredWidth() + extra, getMeasuredHeight());
        }
    }

    private float dp(float value) {
        return TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value,
                getResources().getDisplayMetrics());
    }

    @Override
    protected void onDraw(Canvas canvas) {
        Layout layout = getLayout();
        if (layout == null) {
            return;
        }
        float size = getTextSize();
        float inflate = size * INFLATE;
        float rim = size * RIM;
        float track = size * TRACK;
        rimPaint.setTextSize(size);
        rimPaint.setTypeface(getTypeface());
        rimPaint.setStrokeWidth(inflate + 2f * rim);
        bodyPaint.setTextSize(size);
        bodyPaint.setTypeface(getTypeface());
        bodyPaint.setStrokeWidth(inflate);
        boolean centered = layout.getAlignment() == Layout.Alignment.ALIGN_CENTER;

        int save = canvas.save();
        canvas.translate(getCompoundPaddingLeft(), getExtendedPaddingTop());
        CharSequence text = getText();
        for (int i = 0; i < layout.getLineCount(); i++) {
            int start = layout.getLineStart(i);
            int end = layout.getLineEnd(i);
            if (end <= start || end > text.length()) {
                continue;
            }
            float x = layout.getLineLeft(i);
            if (centered) {
                x -= track * (end - start - 1) / 2f;
            }
            float y = layout.getLineBaseline(i);
            for (int at = start; at < end; at++) {
                canvas.drawText(text, at, at + 1, x, y, rimPaint);
                canvas.drawText(text, at, at + 1, x, y, bodyPaint);
                x += bodyPaint.measureText(text, at, at + 1) + track;
            }
        }
        canvas.restoreToCount(save);
    }
}
