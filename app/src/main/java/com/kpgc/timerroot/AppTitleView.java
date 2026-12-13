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
 * (Baloo 2) plus two strokes, so no system font is copied into the APK.
 *
 * The "inflate" amount follows the text size, like a variable weight axis:
 * bigger type gets a thicker body and rim.
 */
final class AppTitleView extends TextView {

    /** Light icy body of the pal, the rim colour. */
    static final int LIGHT_BLUE = 0xFFB7E3FA;
    /** Dark blue of the ears and markings, the body colour. */
    static final int DARK_BLUE = 0xFF2F5FA8;

    /** Extra body thickness, as a fraction of the text size. */
    private static final float INFLATE = 0.07f;
    /** Rim thickness, as a fraction of the text size. */
    private static final float RIM = 0.03f;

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
        bodyPaint.setColor(DARK_BLUE);
    }

    static Typeface typeface(Context context) {
        if (face == null) {
            try {
                face = new Typeface.Builder(context.getAssets(),
                        "fonts/Baloo2-ExtraBold.ttf").setWeight(800).build();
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
        rimPaint.setTextSize(size);
        rimPaint.setTypeface(getTypeface());
        rimPaint.setStrokeWidth(inflate + 2f * rim);
        bodyPaint.setTextSize(size);
        bodyPaint.setTypeface(getTypeface());
        bodyPaint.setStrokeWidth(inflate);

        int save = canvas.save();
        canvas.translate(getCompoundPaddingLeft(), getExtendedPaddingTop());
        CharSequence text = getText();
        for (int i = 0; i < layout.getLineCount(); i++) {
            int start = layout.getLineStart(i);
            int end = layout.getLineEnd(i);
            if (end > start && end <= text.length()) {
                float x = layout.getLineLeft(i);
                float y = layout.getLineBaseline(i);
                canvas.drawText(text, start, end, x, y, rimPaint);
                canvas.drawText(text, start, end, x, y, bodyPaint);
            }
        }
        canvas.restoreToCount(save);
    }
}
